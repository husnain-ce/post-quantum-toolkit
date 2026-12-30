// SPDX-License-Identifier: Apache-2.0 OR MIT

package dns

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"

	"github.com/husnain-ce/post-quantum-toolkit/pqplay/play"
)

const txt = 16

func text(parts ...string) (data []byte) {
	for _, part := range parts {
		data = append(data, byte(len(part)))
		data = append(data, part...)
	}
	return data
}

// Only the DNS announcement is in scope. This family does not serve
// or check the MTA-STS HTTPS policy file.
func policies(sts, reports bool) setup {
	return func(z *zone, _ *play.Lab) (play.Handler, error) {
		owner := "_mta-sts." + domain
		if sts {
			if !reports {
				z.aliasTarget = "policy." + domain
				z.add(owner, cname, name(z.aliasTarget))
				owner = z.aliasTarget
			}
			z.add(owner, txt, text("v=ST", "Sv1; id=20261230"))
		} else {
			z.add(owner, txt, text("site verification"))
		}
		owner = "_smtp._tls." + domain
		if reports {
			z.add(owner, txt, text("v=TLS", "RPTv1; rua=mailto:reports@", domain))
		} else {
			z.add(owner, txt, text("site verification"))
		}
		return nil, nil
	}
}

func dkim(size int) setup {
	return func(z *zone, _ *play.Lab) (play.Handler, error) {
		// Size zero puts the key at a different selector on every run.
		selector, bits := "mail", size
		switch bits {
		case 0:
			selector, bits = "other", 2048
		case 2048:
			z.truncate = txt
		}
		key, err := rsa.GenerateKey(rand.Reader, bits)
		if err != nil {
			return nil, err
		}
		der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
		if err != nil {
			return nil, err
		}
		value := "v=DKIM1; k=rsa; p=" + base64.StdEncoding.EncodeToString(der)
		z.add(selector+"._domainkey."+domain, txt, text(value[:200], value[200:]))
		return nil, nil
	}
}
