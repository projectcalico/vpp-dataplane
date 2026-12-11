// Copyright (C) 2020 Cisco Systems Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//    http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or
// implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package felix

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"

	"github.com/projectcalico/calico/felix/proto"
	"google.golang.org/protobuf/encoding/protowire"
	pb "google.golang.org/protobuf/proto"
)

// Calico v3.32 used these envelope fields for host metadata. Calico v3.33
// reserves them and uses fields 14 and 18 for the consolidated messages.
const (
	legacyHostMetadataV6Update   = 35
	legacyHostMetadataV6Remove   = 36
	legacyHostMetadataV4V6Update = 37
	legacyHostMetadataV4V6Remove = 38
)

func (s *Server) MessageReader(conn net.Conn) <-chan interface{} {
	ch := make(chan interface{})

	go func() {
		var legacyHostMetadata bool
		for {
			msg, err := s.recvMessage(conn, &legacyHostMetadata)
			if err != nil {
				if errors.Is(err, io.EOF) && msg == nil {
					s.log.Debug("EOF on felix-dataplane.sock")
				} else {
					s.log.Errorf("Error on felix-dataplane.sock err=%v msg=%v", err, msg)
				}
				break
			}
			if msg != nil {
				/* Only send supported messages */
				ch <- msg
			}
		}
		close(ch)
	}()

	return ch
}

func (s *Server) recvMessage(conn net.Conn, legacyHostMetadata *bool) (msg interface{}, err error) {
	buf := make([]byte, 8)
	_, err = io.ReadFull(conn, buf)
	if err != nil {
		return
	}
	length := binary.LittleEndian.Uint64(buf)

	data := make([]byte, length)
	_, err = io.ReadFull(conn, data)
	if err != nil {
		return
	}

	envelope := proto.ToDataplane{}
	err = pb.Unmarshal(data, &envelope)
	if err != nil {
		s.log.Warnf("Skipping invalid message from felix-dataplane.sock: %v", err)
		return nil, nil
	}

	switch payload := envelope.Payload.(type) {
	case *proto.ToDataplane_ConfigUpdate:
		msg = payload.ConfigUpdate
	case *proto.ToDataplane_InSync:
		msg = payload.InSync
	case *proto.ToDataplane_IpsetUpdate:
		msg = payload.IpsetUpdate
	case *proto.ToDataplane_IpsetDeltaUpdate:
		msg = payload.IpsetDeltaUpdate
	case *proto.ToDataplane_IpsetRemove:
		msg = payload.IpsetRemove
	case *proto.ToDataplane_ActivePolicyUpdate:
		msg = payload.ActivePolicyUpdate
	case *proto.ToDataplane_ActivePolicyRemove:
		msg = payload.ActivePolicyRemove
	case *proto.ToDataplane_ActiveProfileUpdate:
		msg = payload.ActiveProfileUpdate
	case *proto.ToDataplane_ActiveProfileRemove:
		msg = payload.ActiveProfileRemove
	case *proto.ToDataplane_HostEndpointUpdate:
		msg = payload.HostEndpointUpdate
	case *proto.ToDataplane_HostEndpointRemove:
		msg = payload.HostEndpointRemove
	case *proto.ToDataplane_WorkloadEndpointUpdate:
		msg = payload.WorkloadEndpointUpdate
	case *proto.ToDataplane_WorkloadEndpointRemove:
		msg = payload.WorkloadEndpointRemove
	case *proto.ToDataplane_HostMetadataUpdate:
		update := payload.HostMetadataUpdate
		// Felix v3.33.1 emits any IPv4 address in this field in CIDR form,
		// including addresses taken from the Node's InternalIP or ExternalIP.
		if net.ParseIP(update.GetIpv4Addr()).To4() != nil && update.GetIpv6Addr() == "" &&
			update.GetAsnumber() == "" && len(update.GetLabels()) == 0 {
			*legacyHostMetadata = true
		}
		if !*legacyHostMetadata {
			msg = update
		}
	case *proto.ToDataplane_HostMetadataRemove:
		if !*legacyHostMetadata {
			msg = payload.HostMetadataRemove
		}
	case *proto.ToDataplane_WireguardEndpointUpdate:
		msg = payload.WireguardEndpointUpdate
	case *proto.ToDataplane_WireguardEndpointRemove:
		msg = payload.WireguardEndpointRemove
	case *proto.ToDataplane_IpamPoolUpdate:
		msg = payload.IpamPoolUpdate
	case *proto.ToDataplane_IpamPoolRemove:
		msg = payload.IpamPoolRemove
	case *proto.ToDataplane_ServiceAccountUpdate:
		msg = payload.ServiceAccountUpdate
	case *proto.ToDataplane_ServiceAccountRemove:
		msg = payload.ServiceAccountRemove
	case *proto.ToDataplane_NamespaceUpdate:
		msg = payload.NamespaceUpdate
	case *proto.ToDataplane_NamespaceRemove:
		msg = payload.NamespaceRemove
	case *proto.ToDataplane_GlobalBgpConfigUpdate:
		msg = payload.GlobalBgpConfigUpdate
	case nil:
		msg, err = decodeLegacyHostMetadata(envelope.ProtoReflect().GetUnknown(), legacyHostMetadata)
		if err != nil {
			s.log.Warnf("Skipping invalid legacy metadata from felix-dataplane.sock: %v", err)
			return nil, nil
		}
	default:
		s.log.WithField("payload", payload).Debug("Ignoring unknown message from felix")
	}

	s.log.WithField("msg", msg).Debug("Received message from dataplane.")

	return
}

func decodeLegacyHostMetadata(fields []byte, legacyHostMetadata *bool) (pb.Message, error) {
	for len(fields) > 0 {
		number, wireType, length := protowire.ConsumeField(fields)
		if length < 0 {
			return nil, protowire.ParseError(length)
		}
		field := fields[:length]
		fields = fields[length:]
		if wireType != protowire.BytesType {
			continue
		}
		var msg pb.Message
		switch number {
		case legacyHostMetadataV6Update, legacyHostMetadataV6Remove:
			*legacyHostMetadata = true
			continue
		case legacyHostMetadataV4V6Update:
			msg = &proto.HostMetadataUpdate{}
		case legacyHostMetadataV4V6Remove:
			msg = &proto.HostMetadataRemove{}
		default:
			continue
		}

		// The legacy full metadata payloads have the same field layout as the
		// current messages. Only the surrounding envelope fields changed.
		_, _, tagLength := protowire.ConsumeTag(field)
		data, _ := protowire.ConsumeBytes(field[tagLength:])
		if err := pb.Unmarshal(data, msg); err != nil {
			return nil, err
		}
		*legacyHostMetadata = true
		return msg, nil
	}
	return nil, nil
}

func (s *Server) SendMessage(conn net.Conn, msg interface{}) (err error) {
	s.log.Debugf("Writing msg (%v) to felix: %#v", s.nextSeqNumber, msg)
	// Wrap the payload message in an envelope so that protobuf takes care of deserialising
	// it as the correct type.
	envelope := &proto.FromDataplane{
		SequenceNumber: s.nextSeqNumber,
	}
	s.nextSeqNumber++
	switch msg := msg.(type) {
	case *proto.ProcessStatusUpdate:
		envelope.Payload = &proto.FromDataplane_ProcessStatusUpdate{ProcessStatusUpdate: msg}
	case *proto.WorkloadEndpointStatusUpdate:
		envelope.Payload = &proto.FromDataplane_WorkloadEndpointStatusUpdate{WorkloadEndpointStatusUpdate: msg}
	case *proto.WorkloadEndpointStatusRemove:
		envelope.Payload = &proto.FromDataplane_WorkloadEndpointStatusRemove{WorkloadEndpointStatusRemove: msg}
	case *proto.HostEndpointStatusUpdate:
		envelope.Payload = &proto.FromDataplane_HostEndpointStatusUpdate{HostEndpointStatusUpdate: msg}
	case *proto.HostEndpointStatusRemove:
		envelope.Payload = &proto.FromDataplane_HostEndpointStatusRemove{HostEndpointStatusRemove: msg}
	case *proto.WireguardStatusUpdate:
		envelope.Payload = &proto.FromDataplane_WireguardStatusUpdate{WireguardStatusUpdate: msg}
	default:
		s.log.WithField("msg", msg).Panic("Unknown message type")
	}
	data, err := pb.Marshal(envelope)

	if err != nil {
		s.log.WithError(err).WithField("msg", msg).Panic(
			"Failed to marshal data")
	}

	lengthBytes := make([]byte, 8)
	binary.LittleEndian.PutUint64(lengthBytes, uint64(len(data)))
	var messageBuf bytes.Buffer
	messageBuf.Write(lengthBytes)
	messageBuf.Write(data)
	for {
		_, err := messageBuf.WriteTo(conn)
		if err == io.ErrShortWrite {
			s.log.Warn("Short write to felix; buffer full?")
			continue
		}
		if err != nil {
			return err
		}
		s.log.Debug("Wrote message to felix")
		break
	}
	return nil
}
