package main

import (
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"syscall"
	"time"
)

type object map[string]any
type request struct {
	enrollment
	Action, ID string
	Config     settings
	Backup     string
}

func check(err error) {
	if err != nil {
		panic(err)
	}
}
func require(ok bool, msg string) {
	if !ok {
		panic(msg)
	}
}
func info(c *x509.Certificate) object {
	return object{"ID": fingerprint(c), "Name": c.Subject.CommonName, "Issuer": c.Issuer.CommonName, "Expires": c.NotAfter.Unix(), "Starts": c.NotBefore.Unix(), "Serial": c.SerialNumber.Text(16), "PEM": string(pemCert(c))}
}
func status() object {
	result := object{"Running": running(), "Boot": enabled()}
	c, err := net.DialTimeout("unix", socketPath, time.Second)
	if err == nil {
		defer c.Close()
		c.SetDeadline(time.Now().Add(time.Second))
		var s snapshot
		if json.NewDecoder(io.LimitReader(c, 256<<10)).Decode(&s) == nil {
			result["Stats"] = s
		}
	}
	return result
}
func describe(db database, s settings) object {
	ca, err := certificate(rootDir + "/ca.crt")
	check(err)
	server, err := certificate(rootDir + "/server.crt")
	check(err)
	list := []object{}
	for id, d := range db.Devices {
		c, err := x509.ParseCertificate(d.DER)
		check(err)
		row := info(c)
		row["Label"] = d.Label
		row["Revoked"] = db.Revoked[id]
		list = append(list, row)
	}
	_, err = os.Stat(rootDir + "/issuer/ca.key")
	return object{"Config": s, "CA": info(ca), "Server": info(server), "Devices": list, "Signer": err == nil, "Revoked": db.Revoked}
}

func factory() {
	check(bootstrap(rootDir))
	if _, err := os.Stat(configFile); os.IsNotExist(err) {
		c, err := certificate(rootDir + "/server.crt")
		check(err)
		host := c.Subject.CommonName
		if len(c.DNSNames) > 0 {
			host = c.DNSNames[0]
		} else if len(c.IPAddresses) > 0 {
			host = c.IPAddresses[0].String()
		}
		check(c.VerifyHostname(host))
		s := settings{Host: host, Port: 443, Local: 9443, Limit: 48, Days: 30, Auto: true}
		s.write()
	}
}
func renew(s settings, force bool) {
	c, err := certificate(rootDir + "/server.crt")
	check(err)
	if force || (s.Auto && time.Until(c.NotAfter) <= time.Duration(s.Days)*24*time.Hour) {
		require(validHost(s.Host) && s.Days > 0 && s.Days <= 90, "invalid renewal settings")
		check(renewServer(rootDir, s.Host))
		if running() {
			execOK(initFile, "restart")
		}
	}
}
func process(method string, r request) object {
	if method == "status" {
		return status()
	}
	if method == "service" {
		require(r.Action == "start" || r.Action == "stop" || r.Action == "restart", "Unknown service action")
		execOK(initFile, r.Action)
		return object{}
	}
	s := current()
	path := rootDir + "/devices.json"
	db, err := readDB(path)
	check(err)
	switch method {
	case "describe":
		return describe(db, s)
	case "settings":
		apply(s, r.Config)
	case "renew":
		renew(s, true)
	case "issue":
		require(s.valid(), "Invalid endpoint settings")
		data, id, err := enroll(rootDir, db, r.enrollment, s.Host, s.Port)
		check(err)
		return object{"Data": data, "ID": id}
	case "rename":
		d, ok := db.Devices[r.ID]
		label := strings.TrimSpace(r.Name)
		require(ok && validLabel.MatchString(label), "Invalid name or ID")
		d.Label = label
		db.Devices[r.ID] = d
		check(db.save(path))
	case "revoke":
		require(validID.MatchString(r.ID), "Invalid fingerprint")
		db.Revoked[r.ID] = true
		check(db.save(path))
	case "backup":
		data, err := backup(rootDir, db, s, r.Password)
		check(err)
		return object{"Data": data}
	case "restore":
		archive, err := openBackup(rootDir, r.Backup, r.Password)
		check(err)
		for id := range db.Revoked {
			archive.DB.Revoked[id] = true
		}
		for id, d := range db.Devices {
			if _, ok := archive.DB.Devices[id]; !ok {
				archive.DB.Devices[id] = d
			}
		}
		require(len(archive.DB.Devices) <= 128, "Inventory full")
		check(archive.DB.save(path))
		apply(s, archive.Config)
	default:
		panic("Unknown operation")
	}
	return object{}
}
func admin(args []string) {
	cli := len(args) == 1 && (args[0] == "init" || args[0] == "tick")
	defer func() {
		if v := recover(); v != nil {
			if cli {
				fmt.Fprintln(os.Stderr, v)
				os.Exit(1)
			}
			json.NewEncoder(os.Stdout).Encode(object{"Error": fmt.Sprint(v)})
		}
	}()
	require(len(args) > 0, "Missing operation")
	if args[0] != "status" && args[0] != "describe" {
		lock, err := os.OpenFile("/var/lock/oc-relay.lock", os.O_CREATE|os.O_RDWR, 0600)
		check(err)
		defer lock.Close()
		check(syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB))
	}
	switch args[0] {
	case "init":
		factory()
		return
	case "tick":
		renew(current(), false)
		return
	}
	var in struct {
		Payload string `json:"payload"`
	}
	check(json.NewDecoder(io.LimitReader(os.Stdin, 240<<10)).Decode(&in))
	var r request
	if in.Payload != "" {
		check(json.Unmarshal([]byte(in.Payload), &r))
	}
	json.NewEncoder(os.Stdout).Encode(process(args[0], r))
}
