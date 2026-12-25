package main

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestLoadProxyBypassList(t *testing.T) {
	dir := t.TempDir()
	filename := filepath.Join(dir, "proxy-bypass.txt")
	content := "" +
		"# comment only\n" +
		"api2.sec-tunnel.com\n" +
		"*.example.com, https://download.test.local/list.txt\n" +
		"api2.sec-tunnel.com # duplicate\n" +
		"\n"
	if err := os.WriteFile(filename, []byte(content), 0o644); err != nil {
		t.Fatalf("os.WriteFile() error = %v", err)
	}

	got, err := loadProxyBypassList(filename)
	if err != nil {
		t.Fatalf("loadProxyBypassList() error = %v", err)
	}

	want := []string{
		"api2.sec-tunnel.com",
		"*.example.com",
		"https://download.test.local/list.txt",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("loadProxyBypassList() = %#v, want %#v", got, want)
	}
}

func TestValidateAuth(t *testing.T) {
	tests := []struct {
		name     string
		user     string
		password string
		wantErr  bool
	}{
		{name: "both empty disables auth"},
		{name: "both set enables auth", user: "alice", password: "s3cret"},
		{name: "username only", user: "alice", wantErr: true},
		{name: "password only", password: "s3cret", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateAuth(tt.user, tt.password)
			if (err != nil) != tt.wantErr {
				t.Fatalf("validateAuth(%q, %q) error = %v, wantErr %v", tt.user, tt.password, err, tt.wantErr)
			}
		})
	}
}
