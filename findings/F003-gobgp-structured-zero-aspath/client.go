package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/osrg/gobgp/v4/api"
	"github.com/osrg/gobgp/v4/pkg/apiutil"
	"github.com/osrg/gobgp/v4/pkg/packet/bgp"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
)

type inputCase struct {
	ID       string `json:"id"`
	Seed     string `json:"seed"`
	Segments []struct {
		Type uint8    `json:"type"`
		ASNs []uint32 `json:"asns"`
	} `json:"segments"`
}

func main() {
	socket := flag.String("socket", "", "daemon gRPC Unix socket")
	bindingPath := flag.String("binding", "", "FuzzerBinding JSON")
	casePath := flag.String("case", "", "structured AS_PATH case")
	output := flag.String("output", "", "result JSON")
	flag.Parse()
	result := map[string]any{}
	write := func() {
		data, err := json.Marshal(result)
		if err == nil {
			err = os.WriteFile(*output, append(data, '\n'), 0600)
		}
		if err != nil {
			panic(err)
		}
	}
	var binding struct {
		Seeds []struct {
			ID      string   `json:"id"`
			Prefix  string   `json:"prefix"`
			NextHop string   `json:"next_hop"`
			ASPath  []uint32 `json:"as_path"`
		} `json:"seeds"`
	}
	data, err := os.ReadFile(*bindingPath)
	if err != nil {
		panic(err)
	}
	if err := json.Unmarshal(data, &binding); err != nil {
		panic(err)
	}
	data, err = os.ReadFile(*casePath)
	if err != nil {
		panic(err)
	}
	var declaration inputCase
	if err := json.Unmarshal(data, &declaration); err != nil {
		panic(err)
	}
	var selected *struct {
		ID      string   `json:"id"`
		Prefix  string   `json:"prefix"`
		NextHop string   `json:"next_hop"`
		ASPath  []uint32 `json:"as_path"`
	}
	for i := range binding.Seeds {
		if binding.Seeds[i].ID == declaration.Seed {
			selected = &binding.Seeds[i]
			break
		}
	}
	if selected == nil {
		panic("case seed is absent from FuzzerBinding")
	}
	segments := make([]bgp.AsPathParamInterface, 0, len(declaration.Segments))
	for _, segment := range declaration.Segments {
		if len(segment.ASNs) > 255 {
			panic("AS path segment is too large")
		}
		segments = append(segments, bgp.NewAs4PathParam(segment.Type, segment.ASNs))
	}
	nlri, err := bgp.NewIPAddrPrefix(netip.MustParsePrefix(selected.Prefix))
	if err != nil {
		panic(err)
	}
	nextHop, err := bgp.NewPathAttributeNextHop(netip.MustParseAddr(selected.NextHop))
	if err != nil {
		panic(err)
	}
	path, err := apiutil.NewPath(bgp.RF_IPv4_UC, nlri, false, []bgp.PathAttributeInterface{
		bgp.NewPathAttributeOrigin(0), bgp.NewPathAttributeAsPath(segments), nextHop,
	}, time.Now())
	if err != nil {
		panic(err)
	}
	connection, err := grpc.NewClient("unix://"+*socket, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		panic(err)
	}
	defer connection.Close()
	client := api.NewGoBgpServiceClient(connection)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	response, err := client.AddPath(ctx, &api.AddPathRequest{
		TableType: api.TableType_TABLE_TYPE_GLOBAL,
		Path:      path,
	})
	if err != nil {
		code := status.Code(err)
		result["rpc_code"] = code.String()
		if code == codes.Unknown && strings.Contains(err.Error(),
			"invalid path: invalid path attributes: AS path segment must contain at least one AS number") {
			result["status"] = "REJECTED"
		} else {
			result["status"] = "ERROR"
		}
		result["error"] = err.Error()
	} else {
		result["status"] = "ACCEPTED"
		result["uuid"] = hex.EncodeToString(response.Uuid)
	}
	result["prefix"] = selected.Prefix
	stream, err := client.ListPath(ctx, &api.ListPathRequest{
		TableType: api.TableType_TABLE_TYPE_GLOBAL,
		Family:    &api.Family{Afi: api.Family_AFI_IP, Safi: api.Family_SAFI_UNICAST},
	})
	if err != nil {
		panic(err)
	}
	paths := []json.RawMessage{}
	for {
		destination, err := stream.Recv()
		if err == io.EOF {
			break
		}
		if err != nil {
			panic(err)
		}
		encoded, err := protojson.Marshal(destination)
		if err != nil {
			panic(err)
		}
		paths = append(paths, json.RawMessage(encoded))
	}
	result["destinations"] = paths
	write()
	fmt.Println(string(mustJSON(result)))
}

func mustJSON(value any) []byte {
	data, err := json.Marshal(value)
	if err != nil {
		panic(err)
	}
	return data
}
