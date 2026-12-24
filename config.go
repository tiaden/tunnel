package tunnel

import (
	"bytes"
	"errors"
	"io"

	"go.yaml.in/yaml/v3"
)

// tunnel_config.yml holds a section per program. Each program refuses a name
// that it does not know in its own section or beside the two sections, and
// leaves the other section unread: a later version of the other program may
// add names to it.

// ClientConfig is the client section.
type ClientConfig struct {
	TunnelType string    `yaml:"tunnel_type"`
	Ssh        SshConfig `yaml:"ssh"`
	Bindings   []Binding `yaml:"bindings"`
}

// SshConfig is what only the ssh tunnel type reads.
type SshConfig struct {
	HostSha256FingerPrint string `yaml:"host_sha256_fingerprint"`
	HostUrl               string `yaml:"host_url"`
	HostUser              string `yaml:"host_user"`
	AuthMethod            string `yaml:"auth_method"`
}

// Binding is one entry of the client's bindings.
type Binding struct {
	Local  string `yaml:"local"`
	Remote string `yaml:"remote"`
}

// ServerConfig is the server section.
type ServerConfig struct {
	Wireguard struct {
		Region map[string]any `yaml:"region"` // a region as a relay map writes it: the server reads it into the library's type
	} `yaml:"wireguard"`
}

// ParseClientConfig returns the client section of content, the text of tunnel_config.yml.
func ParseClientConfig(content []byte) (ClientConfig, error) {
	var file clientFile
	err := decode(content, &file)
	return file.Client, err
}

// ParseServerConfig returns the server section of content, the text of tunnel_config.yml.
func ParseServerConfig(content []byte) (ServerConfig, error) {
	var file serverFile
	err := decode(content, &file)
	return file.Server, err
}

// The file as each program reads it. Their names show in the errors.
type (
	clientFile struct {
		Client ClientConfig `yaml:"client"`
		Server yaml.Node    `yaml:"server"` // unread
	}
	serverFile struct {
		Client yaml.Node    `yaml:"client"` // unread
		Server ServerConfig `yaml:"server"`
	}
)

// decode reads content into file, refusing the names that file does not have
// and a second document, which would go unread. Empty content leaves file as
// it is.
func decode(content []byte, file any) error {
	d := yaml.NewDecoder(bytes.NewReader(content))
	d.KnownFields(true)
	if err := d.Decode(file); err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	if !errors.Is(d.Decode(new(yaml.Node)), io.EOF) {
		return errors.New("more than one YAML document: only the first would be read")
	}
	return nil
}
