package tls

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/xtls/xray-core/main/commands/base"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/decoy"
)

var cmdDecoy = &base.Command{
	UsageLine: "{{.Exec}} tls decoy222 [-addr <ip:port>] [-hex <text>] [<dialMode>]",
	Short:     "Check a Decoy222 dialMode",
	Long: `
Check a Decoy222 dialMode and print what it means. The leading "Decoy222." can be left out.

Arguments:

	-addr
		Also measure the hop count to this server.

	-hex
		Print the hex dialMode for this text. \r \n \t \xHH work.
`,
}

func init() {
	cmdDecoy.Run = executeDecoy
}

var (
	decoyAddr = cmdDecoy.Flag.String("addr", "", "")
	decoyText = cmdDecoy.Flag.String("hex", "", "")
)

var otherDialMode = regexp.MustCompile(`^(oob|ttl)[46]?\.[0-9,_]+(;|$)`)

func hexDialMode(text string) (string, error) {
	raw, err := strconv.Unquote(`"` + strings.NewReplacer(`"`, `\"`, "\r", `\r`, "\n", `\n`).Replace(text) + `"`)
	if err != nil {
		return "", fmt.Errorf("bad escape in %q", text)
	}
	mode := "Decoy222.hex.0x" + hex.EncodeToString([]byte(raw))
	if _, err := internet.CheckDialMode(mode); err != nil {
		return "", fmt.Errorf("%q is too short for a decoy", text)
	}
	return mode, nil
}

func executeDecoy(cmd *base.Command, args []string) {
	if *decoyText != "" {
		mode, err := hexDialMode(*decoyText)
		if err != nil {
			base.Fatalf("%s", err)
		}
		fmt.Println(mode)
		return
	}
	if cmdDecoy.Flag.NArg() < 1 {
		base.Fatalf("dialMode not specified")
	}
	if err := describeDecoy(os.Stdout, cmdDecoy.Flag.Arg(0)); err != nil {
		base.Fatalf("%s", err)
	}
	if *decoyAddr == "" {
		return
	}
	if _, err := netip.ParseAddrPort(*decoyAddr); err != nil {
		base.Fatalf("-addr needs an <ip:port>, a domain is not looked up: %s", *decoyAddr)
	}
	conn, err := net.DialTimeout("tcp", *decoyAddr, 10*time.Second)
	if err != nil {
		base.Fatalf("%s", err)
	}
	defer conn.Close()
	hop := decoy.MeasureHop(context.Background(), conn)
	if hop < 1 {
		fmt.Println("hop: not measured (Linux, Android and Windows only, and the server must answer)")
		return
	}
	fmt.Println("hop:", hop)
	if ttl := decoy.AutoTTL(hop); ttl > 0 {
		fmt.Println("auto ttl:", ttl)
	} else {
		fmt.Println("auto ttl: none, the server is too near")
	}
}

func describeDecoy(w io.Writer, dialMode string) error {
	if low := strings.ToLower(dialMode); !strings.HasPrefix(low, "decoy222.") && !otherDialMode.MatchString(low) {
		dialMode = "Decoy222." + dialMode
	}
	o, err := internet.CheckDialMode(dialMode)
	if err != nil {
		return err
	}
	if o == nil {
		return errors.New("no Decoy222 in this dialMode")
	}
	fmt.Fprintln(w, "dialMode: valid")
	fmt.Fprintln(w, "strict:", o.Strict())
	if o.TransmitFile() {
		fmt.Fprintln(w, "transmitfile: true (Windows: no WinDivert)")
	}
	if cuts := o.Cuts(); cuts != "" {
		fmt.Fprintln(w, "cuts:", cuts)
	}
	fmt.Fprintln(w, "method:", o.Method())
	fmt.Fprintln(w, "drop:", o.Drop())
	if name := o.EmbedName(); name != "" {
		fmt.Fprintln(w, "decoy name:", name)
	}
	return nil
}
