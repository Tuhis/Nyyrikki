package awsexec_test

import (
	"github.com/Tuhis/Nyyrikki/internal/awsexec"
	"github.com/Tuhis/Nyyrikki/internal/awstarget"
)

func init() {
	awsexec.ParseAWS = func(argv []string, stdin []byte) ([]string, error) {
		r, err := awstarget.Parse(argv, stdin, false, []string{"eu-north-1", "us-east-1"})
		if err != nil {
			return nil, err
		}
		return r.Argv(), nil
	}
}
