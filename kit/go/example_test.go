// SPDX-License-Identifier: Apache-2.0 OR MIT

package hfc_test

import (
	"fmt"
	"log"

	hfc "github.com/husnain-ce/post-quantum-toolkit/kit/go"
)

func Example() {
	// The reader makes a decryption key and gives away the public half. The
	// writer does the same with a signing key.
	reader, err := hfc.GenerateDecryptionKey(hfc.HybridX25519)
	if err != nil {
		log.Fatal(err)
	}
	writer, err := hfc.GenerateSigningKey(hfc.HybridX25519)
	if err != nil {
		log.Fatal(err)
	}
	// Save policy.String() for later. Each call to NewPolicy draws a fresh ID.
	policy, err := hfc.NewPolicy("archive", hfc.HybridX25519, true)
	if err != nil {
		log.Fatal(err)
	}

	file, err := hfc.Seal([]byte("the books of 2026"), hfc.SealOptions{
		Policy:  policy,
		Purpose: "archive",
		To:      []*hfc.EncryptionKey{reader.Public()},
		Sign:    writer,
	})
	if err != nil {
		log.Fatal(err)
	}

	opened, err := hfc.Open(file, hfc.OpenOptions{
		Policy:  policy,
		Purpose: "archive",
		Key:     reader,
		Trust:   []*hfc.VerificationKey{writer.Public()},
	})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(string(opened.Plaintext))

	_, err = hfc.Open(file[:len(file)-1], hfc.OpenOptions{
		Policy: policy, Purpose: "archive", Key: reader, Trust: []*hfc.VerificationKey{writer.Public()},
	})
	fmt.Println(hfc.KindOf(err))
	// Output:
	// the books of 2026
	// failed
}
