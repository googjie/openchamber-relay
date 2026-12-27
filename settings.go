package main

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	rootDir    = "/etc/oc-relay"
	initFile   = "/etc/init.d/oc-relay"
	configFile = "/etc/config/oc_relay"
)

type settings struct {
	Host                     string
	Port, Local, Limit, Days int
	Boot, Auto, Wan, Lan     bool
	Address                  string
}

func command(bin string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c := exec.CommandContext(ctx, bin, args...)
	out, err := c.Output()
	return strings.TrimSpace(string(out)), err
}
func uci(k string) string { s, _ := command("uci", "-q", "get", k); return s }
func enabled() bool       { _, err := command(initFile, "enabled"); return err == nil }
func running() bool       { _, err := command(initFile, "running"); return err == nil }
func number(s string) int { i, _ := strconv.Atoi(s); return i }
func current() settings {
	s := settings{Boot: enabled()}
	out, err := command("uci", "-q", "show", "oc_relay")
	check(err)
	for _, line := range strings.Split(out, "\n") {
		k, v, _ := strings.Cut(line, "=")
		v = strings.Trim(v, "'")
		switch k {
		case "oc_relay.main.host":
			s.Host = v
		case "oc_relay.main.port":
			s.Port = number(v)
		case "oc_relay.main.local_port":
			s.Local = number(v)
		case "oc_relay.main.limit":
			s.Limit = number(v)
		case "oc_relay.main.renew_days":
			s.Days = number(v)
		case "oc_relay.main.auto":
			s.Auto = v == "1"
		}
	}
	s.Wan = uci("firewall.oc_relay") == "redirect" && uci("firewall.oc_relay.enabled") != "0"
	s.Lan = uci("firewall.oc_relay_lan") == "redirect" && uci("firewall.oc_relay_lan.enabled") != "0"
	s.Address = uci("firewall.oc_relay_lan.src_dip")
	return s
}

var dnsLabel = regexp.MustCompile("^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")

func validHost(h string) bool {
	if ip := net.ParseIP(h); ip != nil {
		return ip.To4() != nil && ip.String() == h
	}
	if len(h) > 253 || strings.Trim(h, ".0123456789") == "" {
		return false
	}
	for _, s := range strings.Split(h, ".") {
		if !dnsLabel.MatchString(s) {
			return false
		}
	}
	return true
}
func (s settings) valid() bool {
	if !validHost(s.Host) || s.Port < 1 || s.Port > 65535 || s.Local < 1024 || s.Local > 65535 || s.Limit < 4 || s.Limit > 256 || s.Days < 1 || s.Days > 90 {
		return false
	}
	ip := net.ParseIP(s.Address)
	return !s.Lan || ip != nil && ip.To4() != nil && ip.String() == s.Address && ip.IsGlobalUnicast() && !ip.IsPrivate()
}
func bit(b bool) string {
	if b {
		return "1"
	}
	return "0"
}
func (s settings) write() {
	require(s.valid(), "Invalid settings")
	data := fmt.Sprintf("config relay 'main'\n\toption host '%s'\n\toption port '%d'\n\toption local_port '%d'\n\toption limit '%d'\n\toption renew_days '%d'\n\toption auto '%s'\n", s.Host, s.Port, s.Local, s.Limit, s.Days, bit(s.Auto))
	check(replace(configFile, []byte(data)))
}
func execOK(cmd string, args ...string) {
	_, err := command(cmd, args...)
	if err != nil {
		panic(cmd + " failed")
	}
}
func saved(path string) []byte { b, err := os.ReadFile(path); check(err); return b }
func clean(pkg string) {
	out, err := command("uci", "changes", pkg)
	check(err)
	require(out == "", "Apply pending UCI changes first")
}
func (s settings) firewall() {
	// Only edit the two relay redirects. Refuse to overwrite unrelated sections.
	for _, lan := range []bool{false, true} {
		key, zone, on := "firewall.oc_relay", "wan", s.Wan
		if lan {
			key, zone, on = "firewall.oc_relay_lan", "lan", s.Lan
		}
		kind := uci(key)
		if kind == "" && !on {
			continue
		}
		if kind != "" {
			require(kind == "redirect" && uci(key+".src") == zone && uci(key+".target") == "DNAT" && uci(key+".dest_ip") == "", "Unexpected existing firewall rule")
		}
		fields := map[string]string{"src": zone, "src_dport": strconv.Itoa(s.Port), "dest_port": strconv.Itoa(s.Local), "target": "DNAT", "family": "ipv4", "reflection": "0", "proto": "tcp", "enabled": bit(on), "name": "OpenChamber mTLS"}
		if lan {
			fields["name"] += " from LAN"
			if on {
				fields["src_dip"] = s.Address
			}
		}
		execOK("uci", "set", key+"=redirect")
		for k, v := range fields {
			execOK("uci", "set", key+"."+k+"="+v)
		}
	}
	execOK("fw4", "check")
	execOK("uci", "commit", "firewall")
	execOK("/etc/init.d/firewall", "reload")
}
func apply(old, s settings) {
	require(s.valid(), "Check domain, ports, limits and public IPv4")
	clean("oc_relay")
	fw := old.Wan != s.Wan || old.Lan != s.Lan || old.Local != s.Local || old.Port != s.Port || s.Lan && s.Address != old.Address
	if old.Local != s.Local {
		l, err := net.Listen("tcp", fmt.Sprintf(":%d", s.Local))
		check(err)
		l.Close()
	}
	before := saved(configFile)
	crt := saved(rootDir + "/server.crt")
	var rules []byte
	if fw {
		clean("firewall")
		rules = saved("/etc/config/firewall")
	}
	restart := running() && (s.Local != old.Local || s.Limit != old.Limit || s.Host != old.Host)
	done := false
	defer func() {
		if done {
			return
		}
		if fw {
			command("uci", "revert", "firewall")
			if v, err := os.ReadFile("/etc/config/firewall"); err != nil || !bytes.Equal(v, rules) {
				replace("/etc/config/firewall", rules)
				command("/etc/init.d/firewall", "reload")
			}
		}
		replace(configFile, before)
		if s.Host != old.Host {
			replace(rootDir+"/server.crt", crt)
		}
		if s.Boot != old.Boot {
			command(initFile, bootCmd(old.Boot))
		}
		if restart {
			command(initFile, "restart")
		}
	}()
	if s.Host != old.Host {
		check(renewServer(rootDir, s.Host))
	}
	s.write()
	if s.Boot != old.Boot {
		execOK(initFile, bootCmd(s.Boot))
	}
	if fw {
		s.firewall()
	}
	if restart {
		execOK(initFile, "restart")
	}
	done = true
}
func bootCmd(enabled bool) string {
	if enabled {
		return "enable"
	}
	return "disable"
}
