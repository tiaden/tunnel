package main

import (
	"go.yaml.in/yaml/v3"
)

type TunnelConfigBinding struct {
	Local  string `yaml:"local"`
	Remote string `yaml:"remote"`
}

// TunnelConfigSsh is what only the ssh tunnel type reads.
type TunnelConfigSsh struct {
	HostSha256FingerPrint string `yaml:"host_sha256_fingerprint"`
	HostUrl               string `yaml:"host_url"`
	HostUser              string `yaml:"host_user"`
	AuthMethod            string `yaml:"auth_method"`
}

type TunnelConfig struct {
	TunnelType string                `yaml:"tunnel_type"`
	Ssh        TunnelConfigSsh       `yaml:"ssh"`
	Bindings   []TunnelConfigBinding `yaml:"bindings"`
}

func getTunnelConfig(fallbackVal string) (TunnelConfig, error) {
	var file struct {
		Client TunnelConfig `yaml:"client"`
	}
	buffer, err := getRequisiteFile("tunnel_config.yml", fallbackVal)
	if err != nil {
		return file.Client, err
	}
	err = yaml.Unmarshal(buffer, &file)
	return file.Client, err
}
