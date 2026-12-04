package main

import (
	"encoding/json"
)

type TunnelConfigBinding struct {
	Local  string `json:"local"`
	Remote string `json:"remote"`
}

// TunnelConfigSsh is what only the ssh tunnel type reads.
type TunnelConfigSsh struct {
	HostSha256FingerPrint string `json:"host_sha256_fingerprint"`
	HostUrl               string `json:"host_url"`
	HostUser              string `json:"host_user"`
	AuthMethod            string `json:"auth_method"`
}

type TunnelConfig struct {
	TunnelType string                `json:"tunnel_type"`
	Ssh        TunnelConfigSsh       `json:"ssh"`
	Bindings   []TunnelConfigBinding `json:"bindings"`
}

func getTunnelConfig(fallbackVal string) (TunnelConfig, error) {
	var config TunnelConfig
	buffer, err := getRequisiteFile("tunnel_config.json", fallbackVal)
	if err != nil {
		return config, err
	}
	err = json.Unmarshal(buffer, &config)
	return config, err
}
