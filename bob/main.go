package main

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"securechat/internal/crypto"
	"securechat/internal/ratchet"
)

type PrekeyBundle struct {
	IdentityKey      []byte `json:"identity_key"`
	SignedPreKey     []byte `json:"signed_prekey"`
	OneTimePreKey    []byte `json:"one_time_prekey"`
	SigningPublicKey []byte `json:"signing_public_key"`
	SignedPreKeySig  []byte `json:"signed_prekey_sig"`
}

type SecureMessage struct {
	FromIdentity []byte `json:"from_identity"`
	EphemeralKey []byte `json:"ephemeral_key"`
	Nonce        []byte `json:"nonce"`
	Ciphertext   []byte `json:"ciphertext"`
}

func main() {
	fmt.Println("[BOB] Generating Bob identity keypair...")
	bobIdentityPriv, bobIdentityPub, err := crypto.GenerateKeyPair()
	if err != nil {
		fmt.Println("[BOB] Error generating identity keypair:", err)
		os.Exit(1)
	}

	fmt.Println("[BOB] Generating Bob signed prekey keypair...")
	bobSignedPrePriv, bobSignedPrePub, err := crypto.GenerateKeyPair()
	if err != nil {
		fmt.Println("[BOB] Error generating signed prekey pair:", err)
		os.Exit(1)
	}

	fmt.Println("[BOB] Generating Bob one-time prekey keypair...")
	bobOneTimePrePriv, bobOneTimePrePub, err := crypto.GenerateKeyPair()
	if err != nil {
		fmt.Println("[BOB] Error generating one-time prekey pair:", err)
		os.Exit(1)
	}

	fmt.Println("[BOB] Generating Bob Ed25519 signing keypair...")
	signingPub, signingPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		fmt.Println("[BOB] Error generating signing keypair:", err)
		os.Exit(1)
	}

	fmt.Println("[BOB] Signing Bob signed prekey...")
	signedPreKeySig := ed25519.Sign(signingPriv, bobSignedPrePub)

	fmt.Println("[BOB] Uploading Bob prekey bundle to server...")
	bundle := PrekeyBundle{
		IdentityKey:      bobIdentityPub,
		SignedPreKey:     bobSignedPrePub,
		OneTimePreKey:    bobOneTimePrePub,
		SigningPublicKey: signingPub,
		SignedPreKeySig:  signedPreKeySig,
	}

	data, err := json.Marshal(bundle)
	if err != nil {
		fmt.Println("[BOB] Error encoding bundle:", err)
		os.Exit(1)
	}

	resp, err := http.Post(
		"http://localhost:8080/upload_prekey?user=bob",
		"application/json",
		bytes.NewBuffer(data),
	)
	if err != nil {
		fmt.Println("[BOB] Error uploading prekey bundle:", err)
		os.Exit(1)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		fmt.Println("[BOB] Server rejected upload:", resp.Status, string(body))
		os.Exit(1)
	}

	var (
		sendRatchet *ratchet.Ratchet
		recvRatchet *ratchet.Ratchet
		ready       bool
		mu          sync.Mutex
	)

	go func() {
		for {
			resp, err := http.Get("http://localhost:8080/fetch_secure?user=bob")
			if err != nil {
				time.Sleep(400 * time.Millisecond)
				continue
			}

			if resp.StatusCode != http.StatusOK {
				resp.Body.Close()
				time.Sleep(400 * time.Millisecond)
				continue
			}

			var msg SecureMessage
			if err := json.NewDecoder(resp.Body).Decode(&msg); err != nil {
				resp.Body.Close()
				time.Sleep(300 * time.Millisecond)
				continue
			}
			resp.Body.Close()

			if len(msg.Ciphertext) == 0 {
				time.Sleep(300 * time.Millisecond)
				continue
			}

			mu.Lock()

			if !ready {
				dh1, err := crypto.DH(bobIdentityPriv, msg.EphemeralKey)
				if err != nil {
					mu.Unlock()
					fmt.Println("[BOB] Error computing DH1:", err)
					continue
				}

				dh2, err := crypto.DH(bobSignedPrePriv, msg.EphemeralKey)
				if err != nil {
					mu.Unlock()
					fmt.Println("[BOB] Error computing DH2:", err)
					continue
				}

				dh3, err := crypto.DH(bobOneTimePrePriv, msg.EphemeralKey)
				if err != nil {
					mu.Unlock()
					fmt.Println("[BOB] Error computing DH3:", err)
					continue
				}

				combined := append([]byte{}, dh1...)
				combined = append(combined, dh2...)
				combined = append(combined, dh3...)

				shared, err := crypto.HKDF(combined, nil, "x3dh-simplified", 32)
				if err != nil {
					mu.Unlock()
					fmt.Println("[BOB] Error deriving shared secret:", err)
					continue
				}

				sendRatchet, err = ratchet.NewRatchet(shared, bobSignedPrePub)
				if err != nil {
					mu.Unlock()
					fmt.Println("[BOB] Error initializing send ratchet:", err)
					continue
				}

				recvRatchet, err = ratchet.NewRatchet(shared, bobSignedPrePub)
				if err != nil {
					mu.Unlock()
					fmt.Println("[BOB] Error initializing receive ratchet:", err)
					continue
				}

				ready = true
				fmt.Println("[BOB] Secure session established with Alice.")
			}

			msgKey, err := recvRatchet.NextMessageKey()
			mu.Unlock()

			if err != nil {
				fmt.Println("[BOB] Receive key derivation error:", err)
				continue
			}

			plaintext, err := crypto.Decrypt(msgKey, msg.Nonce, msg.Ciphertext, nil)
			if err != nil {
				fmt.Println("[BOB] Decryption failed:", err)
				continue
			}

			fmt.Printf("\n[BOB] Alice: %s\n", string(plaintext))
			fmt.Print("[BOB] You: ")
		}
	}()

	fmt.Println("[BOB] Waiting for Alice. Type /quit to exit after session starts.")
	reader := bufio.NewReader(os.Stdin)

	for {
		fmt.Print("[BOB] You: ")

		text, err := reader.ReadString('\n')
		if err != nil {
			fmt.Println("[BOB] Input error:", err)
			continue
		}

		text = strings.TrimSpace(text)
		if text == "" {
			continue
		}

		if text == "/quit" {
			fmt.Println("[BOB] Exiting.")
			return
		}

		mu.Lock()
		if !ready {
			mu.Unlock()
			fmt.Println("[BOB] Session is not ready yet. Wait for Alice to send the first message.")
			continue
		}

		msgKey, err := sendRatchet.NextMessageKey()
		mu.Unlock()

		if err != nil {
			fmt.Println("[BOB] Send key derivation error:", err)
			continue
		}

		nonce, ciphertext, err := crypto.Encrypt(msgKey, []byte(text), nil)
		if err != nil {
			fmt.Println("[BOB] Encryption error:", err)
			continue
		}

		msg := SecureMessage{
			FromIdentity: bobIdentityPub,
			EphemeralKey: bobIdentityPub,
			Nonce:        nonce,
			Ciphertext:   ciphertext,
		}

		data, err := json.Marshal(msg)
		if err != nil {
			fmt.Println("[BOB] JSON encode error:", err)
			continue
		}

		sendResp, err := http.Post(
			"http://localhost:8080/send_secure?to=alice",
			"application/json",
			bytes.NewBuffer(data),
		)
		if err != nil {
			fmt.Println("[BOB] Send error:", err)
			continue
		}

		body, _ := io.ReadAll(sendResp.Body)
		sendResp.Body.Close()

		if sendResp.StatusCode != http.StatusOK {
			fmt.Println("[BOB] Server rejected message:", sendResp.Status, string(body))
			continue
		}

		fmt.Println("[BOB] Message sent.")
	}
}
