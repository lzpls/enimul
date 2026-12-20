package core

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"

	"github.com/lzpls/enimul/internal/buffer"
	"github.com/lzpls/enimul/internal/dial"
	E "github.com/lzpls/enimul/internal/errors"
	F "github.com/lzpls/enimul/internal/fmt"
	"github.com/lzpls/enimul/internal/log"
)

type tunnelSession = struct {
	logger                 log.Logger
	p                      *Policy
	cliConn, dstConn       *net.TCPConn
	oldTarget              string
	target                 *dial.Dst
	originHost, originPort string
	port                   string
	fromSNIProxy           bool
}

func (s *Server) dialInTunnel(ts *tunnelSession) (ok bool) {
	if ts.dstConn != nil {
		return true
	}
	var err error
	ts.dstConn, err = s.dialer.DialTimeout(ts.target, ts.port, ts.p.ConnectTimeout, ts.p.DialDelay)
	if err == nil {
		return true
	}
	ts.logger.Error("Connection to ", ts.oldTarget, " failed: ", err)
	return false
}

func (s *Server) handleTunnel(ts *tunnelSession) {
	closeConns := deferred(func() {
		ts.cliConn.Close()
		if ts.dstConn != nil {
			ts.dstConn.Close()
		}
	})
	defer closeConns.do()

	if ts.p.Mode == ModeRaw {
		if !s.dialInTunnel(ts) {
			return
		}
	} else {
		br := bufio.NewReader(ts.cliConn)
		peekBytes, err := br.Peek(10)
		if err != nil {
			if len(peekBytes) == 0 && errors.Is(err, io.EOF) {
				ts.logger.Error("Empty tunnel")
			} else {
				ts.logger.Error("Read first packet: ", err)
			}
			return
		}

		if peekBytes[0] == tlsRecordTypeHandshake {
			if peekBytes[1] == tlsMajorVersion {
				payloadLen := binary.BigEndian.Uint16(peekBytes[3:5])
				if !checkClientHelloPayloadLength(ts.logger, payloadLen) || !s.handleTLS(ts, tlsRecordHeaderLen+int(payloadLen), br) {
					return
				}
			}
		} else if bytesHasPrefix(peekBytes,
			"GET ", "POST ", "HEAD ", "PUT ", "DELETE ",
			"OPTIONS ", "TRACE ", "PATCH ",
		) {
			if !s.handleHTTP(ts, br) {
				return
			}
		} else {
			ts.logger.Info("Unknown protocol")
			if !s.dialInTunnel(ts) {
				return
			}
		}
		if !drainBuffered(ts.logger, br, ts.dstConn) {
			return
		}
	}

	closeConns.disarm()
	forwardTCP(ts.logger, ts.cliConn, ts.dstConn, ts.originHost)
}

func (s *Server) handleHTTP(ts *tunnelSession, br *bufio.Reader) (ok bool) {
	intercept := ts.p.HttpStatus != 0 && ts.p.HttpStatus != unsetInt
	rawReq, host, requestURI, err := readRawHTTPRequest(br, 64<<10, intercept)
	if err != nil {
		ts.logger.Error("Read raw HTTP request: ", err)
		return false
	}

	evalHost := host
	if evalHost == "" {
		evalHost = ts.originHost
	}

	if intercept {
		status := ts.p.HttpStatus
		ts.logger.Info("HTTP intercept host=", evalHost, " status=", status)
		statusText := http.StatusText(status)
		if statusText == "" {
			statusText = "Unknown"
		}
		var resp string
		switch ts.p.HttpStatus {
		case 301, 302:
			resp = F.Concat("HTTP/1.1 ", status, " ", statusText, "\r\nLocation: https://", host, requestURI, "\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		default:
			resp = F.Concat("HTTP/1.1 ", status, " ", statusText, "\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		}
		ts.cliConn.Write([]byte(resp))
		return false
	}

	ts.logger.Info("HTTP forward host=", evalHost)

	if !s.dialInTunnel(ts) {
		ts.cliConn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"))
		return false
	}

	if _, err := ts.dstConn.Write(rawReq); err != nil {
		ts.logger.Error("Forward raw HTTP request: ", err)
		return false
	}

	return true
}

func readRawHTTPRequest(br *bufio.Reader, maxHeaderSize int, intercept bool) (
	rawHeader []byte, host string, requestURI string, err error,
) {
	var buf bytes.Buffer
	for {
		line, err := br.ReadSlice('\n')
		if err != nil {
			return nil, "", "", err
		}
		buf.Write(line)
		if buf.Len() > maxHeaderSize {
			return nil, "", "", E.New("http header too large")
		}
		b := buf.Bytes()
		if len(b) >= 4 && bytes.HasSuffix(b, []byte("\r\n\r\n")) {
			break
		}
		if len(b) >= 2 && bytes.HasSuffix(b, []byte("\n\n")) {
			break
		}
	}

	rawHeader = buf.Bytes()

	lowerHeader := bytes.ToLower(rawHeader)
	hostIdx := bytes.Index(lowerHeader, []byte("host:"))
	if hostIdx != -1 {
		start := hostIdx + 5
		for start < len(rawHeader) && (rawHeader[start] == ' ' || rawHeader[start] == '\t') {
			start++
		}
		end := start
		for end < len(rawHeader) && rawHeader[end] != '\r' && rawHeader[end] != '\n' {
			end++
		}
		host = string(bytes.TrimSpace(rawHeader[start:end]))
	}

	if intercept {
		firstLineEnd := bytes.Index(rawHeader, []byte("\r\n"))
		if firstLineEnd == -1 {
			firstLineEnd = bytes.Index(rawHeader, []byte("\n"))
		}
		if firstLineEnd > 0 {
			parts := bytes.SplitN(rawHeader[:firstLineEnd], []byte(" "), 3)
			if len(parts) >= 2 {
				requestURI = string(parts[1])
			}
		}
	}

	return rawHeader, host, requestURI, nil
}

func (s *Server) handleTLS(ts *tunnelSession, recordLen int, br *bufio.Reader) (ok bool) {
	record := buffer.Get(recordLen)
	defer buffer.Put(record)
	if _, err := io.ReadFull(br, record); err != nil {
		ts.logger.Error("Read first record: ", err)
		return
	}
	prtVer, sniStart, sniLen, isTLS13, hasECH, err := parseClientHello(record)
	if err != nil {
		ts.logger.Error("Parse record: ", err)
		return
	}
	if ts.p.Mode == ModeTLSAlert {
		sendTLSAlert(ts.logger, ts.cliConn, prtVer, tlsAlertAccessDenied, tlsAlertLevelFatal)
		return
	}
	if !checkTLS13Only(ts.logger, isTLS13, ts.p, ts.cliConn, prtVer) {
		return
	}

	var mode Mode
	if sniStart <= 0 {
		const msg = "SNI not found"
		if ts.fromSNIProxy {
			ts.logger.Error(msg)
			return
		}
		ts.logger.Info(msg)
		mode = ModeDirect
	} else if hasECH {
		if ts.fromSNIProxy {
			ts.logger.Error("ECH detected (SNI=", record[sniStart:sniStart+sniLen], "), ignored")
			return
		}
		if ts.p.DisableECHPassthrough.IsTrue() {
			ts.logger.Info("ECH detected (SNI=", record[sniStart:sniStart+sniLen], ")")
		} else {
			ts.logger.Info("ECH detected (SNI=", record[sniStart:sniStart+sniLen], "), ignored")
			mode = ModeDirect
		}
	} else if sniStr := string(record[sniStart : sniStart+sniLen]); ts.fromSNIProxy || ts.originHost != sniStr {
		if ts.fromSNIProxy {
			ts.logger.Info("CONNECT ", sniStr)
			ts.originHost = sniStr
		} else {
			ts.logger.Info("Mismatched SNI: ", sniStr)
		}
		switch ts.p.SniffOverrideMode {
		case SniffOverrideRouteOnly:
			if sniPolicy, exists := s.policyEvaluator.getDomainPolicy(sniStr); exists {
				switch sniPolicy.Mode {
				case ModeBlock:
					ts.logger.Info("Connection blocked: ", sniStr)
					return
				case ModeTLSAlert:
					ts.logger.Info("Connection blocked (TLS alert): ", sniStr)
					sendTLSAlert(ts.logger, ts.cliConn, prtVer, tlsAlertAccessDenied, tlsAlertLevelFatal)
					return
				}
				if !checkTLS13Only(ts.logger, isTLS13, sniPolicy, ts.cliConn, prtVer) {
					return
				}
				ts.p = mergePolicies(sniPolicy, ts.p)
				ts.logger.Info("SNI policy:", ts.p)
			}
		case SniffOverrideAlways, SniffOverridePolicyExists:
			newDst, sniPolicy, failed, blocked, policyNotExists := s.policyEvaluator.genPolicy(
				ts.logger, sniStr, false, !ts.fromSNIProxy && ts.p.SniffOverrideMode == SniffOverridePolicyExists)
			switch {
			case failed:
				if ts.fromSNIProxy {
					ts.logger.Error("Failed to generate SNI Policy")
					return
				}
				ts.logger.Warn("Failed to generate SNI policy; falling back to origin")
			case policyNotExists:
				ts.logger.Info("SNI policy not found; falling back to origin")
			default:
				if blocked {
					ts.logger.Info("Connection blocked: ", sniStr)
					return
				}
				if sniPolicy.Mode == ModeTLSAlert {
					ts.logger.Info("Connection blocked (TLS alert): ", sniStr)
					sendTLSAlert(ts.logger, ts.cliConn, prtVer, tlsAlertAccessDenied, tlsAlertLevelFatal)
					return
				}
				if !checkTLS13Only(ts.logger, isTLS13, sniPolicy, ts.cliConn, prtVer) {
					return
				}
				if ts.fromSNIProxy {
					ts.logger.Info("Policy:", sniPolicy)
				} else {
					ts.logger.Info("SNI policy:", sniPolicy)
				}
				port := ts.originPort
				if sniPolicy.Port != 0 && sniPolicy.Port != unsetInt {
					port = F.Int(sniPolicy.Port)
				}
				newConn, err := s.dialer.DialTimeout(newDst, port, sniPolicy.ConnectTimeout, sniPolicy.DialDelay)
				if err == nil {
					if ts.dstConn != nil {
						ts.dstConn.Close()
					}
					ts.dstConn, ts.p, ts.target, ts.port = newConn, sniPolicy, newDst, port
					if !ts.fromSNIProxy {
						ts.logger.Info("Target has been changed to ", sniStr)
					}
				} else if ts.fromSNIProxy {
					ts.logger.Error("Connection to ", net.JoinHostPort(sniStr, port), " failed:", err)
					return
				} else {
					ts.logger.Error("Connection to ", net.JoinHostPort(sniStr, port), " failed:", err, "; falling back to origin")
				}
			}
		}
	}

	if !s.dialInTunnel(ts) {
		return
	}
	if mode == ModeUnset {
		mode = ts.p.Mode
	}

	switch mode {
	case ModeDirect, ModeRaw:
		if _, err = ts.dstConn.Write(record); err != nil {
			ts.logger.Error("Send ClientHello directly: ", err)
			return
		}
		ts.logger.Info("Sent ClientHello directly")
	case ModeTLSRF:
		if err = sendRecords(ts.dstConn, record, sniStart, sniLen,
			ts.p.NumRecords, ts.p.NumSegments, ts.p.MinorVer,
			ts.p.OOB.IsTrue(), ts.p.OOBEx.IsTrue(),
			ts.p.WaitForAck.IsTrue(), ts.p.SendInterval); err != nil {
			ts.logger.Error("TLS fragment: ", err)
			return
		}
		ts.logger.Info("Sent ClientHello in fragments")
	case ModeTTLD:
		ttl, err := s.ttlProbeManager.getFakeTTL(ts.logger, ts.p, ts.dstConn.RemoteAddr().(*net.TCPAddr).AddrPort())
		if err != nil {
			ts.logger.Error("Get fake TTL: ", err)
			return
		}
		if err = desyncSend(
			ts.dstConn, record,
			sniStart, sniLen, ttl, ts.p.FakeSleep,
		); err != nil {
			ts.logger.Error("TTL desync: ", err)
			return
		}
		ts.logger.Info("Sent ClientHello with fake packet")
	}
	return true
}

func checkClientHelloPayloadLength(logger log.Logger, payloadLen uint16) bool {
	if payloadLen > 1<<14 {
		logger.Error("Invalid payload length: ", payloadLen)
		return false
	}
	return true
}

func checkTLS13Only(logger log.Logger, isTLS13 bool, p *Policy, conn *net.TCPConn, prtVer []byte) (ok bool) {
	if !isTLS13 && p.TLS13Only.IsTrue() {
		logger.Info("Connection blocked: supported_version missing from ClientHello")
		sendTLSAlert(logger, conn, prtVer, tlsAlertProtocolVersion, tlsAlertLevelFatal)
		return
	}
	return true
}

const (
	tlsAlertLevelFatal      byte = 2
	tlsAlertAccessDenied    byte = 70
	tlsAlertProtocolVersion byte = 49
)

func sendTLSAlert(logger log.Logger, conn *net.TCPConn, prtVer []byte, desc byte, level byte) {
	_, err := conn.Write([]byte{0x15, prtVer[0], prtVer[1], 0x0, 0x2, level, desc})
	if err != nil {
		logger.Error("Send TLS alert: ", err)
	}
}

const (
	tlsRecordTypeHandshake      = 0x16
	tlsMajorVersion             = 0x3
	tlsRecordHeaderLen          = 5
	tlsHandshakeHeaderLen       = 4
	tlsHandshakeTypeClientHello = 0x1
	tlsExtTypeSNI               = 0x0000
	tlsExtTypeSupportedVersions = 0x002b
	tlsExtTypeECH               = 0xfe0d
)

func parseClientHello(data []byte) (prtVer []byte, sniStart int, sniLen int, isTLS13, hasECH bool, err error) {
	if data[0] != tlsRecordTypeHandshake {
		return nil, -1, 0, false, false, E.New("not a TLS handshake record")
	}

	if data[1] != tlsMajorVersion {
		return nil, -1, 0, false, false, E.New("not a standard TLS record")
	}

	recordLen := int(binary.BigEndian.Uint16(data[3:5]))
	if len(data) < tlsRecordHeaderLen+recordLen {
		return nil, -1, 0, false, false, E.New("record length exceeds data size")
	}
	offset := tlsRecordHeaderLen

	if recordLen < tlsHandshakeHeaderLen {
		return nil, -1, 0, false, false, E.New("handshake message too short")
	}
	if data[offset] != tlsHandshakeTypeClientHello {
		return nil, -1, 0, false, false, fmt.Errorf("not a ClientHello handshake (type=%d)", data[offset])
	}
	handshakeLen := int(uint32(data[offset+1])<<16 | uint32(data[offset+2])<<8 | uint32(data[offset+3]))
	if handshakeLen+tlsHandshakeHeaderLen > recordLen {
		return nil, -1, 0, false, false, E.New("handshake length exceeds record length")
	}
	offset += tlsHandshakeHeaderLen

	if handshakeLen < 2+32+1 {
		return nil, -1, 0, false, false, E.New("ClientHello too short for mandatory fields")
	}
	prtVer = data[offset : offset+2]
	offset += 2 + 32
	if offset >= len(data) {
		return prtVer, -1, 0, false, false, E.New("unexpected end after Random")
	}
	sessionIDLen := int(data[offset])
	offset++
	if offset+sessionIDLen > len(data) {
		return prtVer, -1, 0, false, false, E.New("session_id length exceeds data")
	}
	offset += sessionIDLen

	if offset+2 > len(data) {
		return prtVer, -1, 0, false, false, E.New("cannot read cipher_suites length")
	}
	csLen := int(binary.BigEndian.Uint16(data[offset : offset+2]))
	offset += 2
	if offset+csLen > len(data) {
		return prtVer, -1, 0, false, false, E.New("cipher_suites exceed data")
	}
	offset += csLen

	if offset >= len(data) {
		return prtVer, -1, 0, false, false, E.New("cannot read compression_methods length")
	}
	compMethodsLen := int(data[offset])
	offset++
	if offset+compMethodsLen > len(data) {
		return prtVer, -1, 0, false, false, E.New("compression_methods exceed data")
	}
	offset += compMethodsLen

	// Extensions
	if offset+2 > len(data) {
		return prtVer, -1, 0, false, false, nil
	}
	extTotalLen := int(binary.BigEndian.Uint16(data[offset : offset+2]))
	offset += 2
	if offset+extTotalLen > len(data) {
		return prtVer, -1, 0, false, false, E.New("extensions length exceeds data")
	}
	extensionsEnd := offset + extTotalLen

	sniStart = -1

	for offset+4 <= extensionsEnd {
		extType := binary.BigEndian.Uint16(data[offset : offset+2])
		extLen := int(binary.BigEndian.Uint16(data[offset+2 : offset+4]))
		extDataStart := offset + 4
		extDataEnd := extDataStart + extLen
		if extDataEnd > extensionsEnd {
			return prtVer, sniStart, sniLen, isTLS13, hasECH, E.New("extension length exceeds extensions block")
		}

		switch extType {
		case tlsExtTypeSupportedVersions:
			isTLS13 = true
		case tlsExtTypeECH:
			hasECH = true
		case tlsExtTypeSNI:
			if sniStart != -1 {
				return prtVer, sniStart, sniLen, isTLS13, hasECH, E.New("duplicate SNI extension")
			}
			if extLen < 2 {
				return prtVer, sniStart, sniLen, isTLS13, hasECH, E.New("malformed SNI extension (too short for list length)")
			}
			listLen := int(binary.BigEndian.Uint16(data[extDataStart : extDataStart+2]))
			if listLen+2 != extLen {
				return prtVer, sniStart, sniLen, isTLS13, hasECH, E.New("SNI list length field mismatch")
			}
			cursor := extDataStart + 2
			if cursor+3 > extDataEnd {
				return prtVer, sniStart, sniLen, isTLS13, hasECH, E.New("SNI entry too short")
			}
			nameType := data[cursor]
			if nameType != 0 {
				return prtVer, sniStart, sniLen, isTLS13, hasECH, E.New("unsupported SNI name type")
			}
			nameLenUint16 := binary.BigEndian.Uint16(data[cursor+1 : cursor+3])
			if nameLenUint16 == 0 {
				return prtVer, sniStart, sniLen, isTLS13, hasECH, E.New("SNI name length is 0")
			}
			nameStart := cursor + 3
			nameLen := int(nameLenUint16)
			nameEnd := nameStart + nameLen
			if nameEnd > extDataEnd {
				return prtVer, sniStart, sniLen, isTLS13, hasECH, E.New("SNI name length exceeds extension")
			}
			sniStart = nameStart
			sniLen = nameLen
		}
		offset = extDataEnd
	}
	return prtVer, sniStart, sniLen, isTLS13, hasECH, nil
}

func bytesHasPrefix(b []byte, prefixes ...string) bool {
	for _, prefix := range prefixes {
		if string(b[:len(prefix)]) == prefix {
			return true
		}
	}
	return false
}
