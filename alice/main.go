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
	fmt.Println("[ALICE] Fetching Bob prekey bundle from server...")

	resp, err := http.Get("http://localhost:8080/prekey?user=bob")
	if err != nil {
		fmt.Println("[ALICE] Error fetching Bob prekey:", err)
		os.Exit(1)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		fmt.Println("[ALICE] Could not fetch Bob prekey bundle. Status:", resp.Status)
		fmt.Println("[ALICE] Run Bob first.")
		os.Exit(1)
	}

	var bundle PrekeyBundle
	if err := json.NewDecoder(resp.Body).Decode(&bundle); err != nil {
		fmt.Println("[ALICE] Error decoding Bob bundle:", err)
		os.Exit(1)
	}

	if len(bundle.IdentityKey) != 32 ||
		len(bundle.SignedPreKey) != 32 ||
		len(bundle.OneTimePreKey) != 32 ||
		len(bundle.SigningPublicKey) != ed25519.PublicKeySize ||
		len(bundle.SignedPreKeySig) != ed25519.SignatureSize {
		fmt.Println("[ALICE] Invalid Bob prekey bundle lengths")
		os.Exit(1)
	}

	if !ed25519.Verify(bundle.SigningPublicKey, bundle.SignedPreKey, bundle.SignedPreKeySig) {
		fmt.Println("[ALICE] SignedPreKey signature verification failed")
		os.Exit(1)
	}

	fmt.Println("[ALICE] SignedPreKey signature verified.")
	fmt.Println("[ALICE] Bob prekey bundle received.")

	alicePriv, alicePub, err := crypto.GenerateKeyPair()
	if err != nil {
		fmt.Println("[ALICE] Error generating Alice keypair:", err)
		os.Exit(1)
	}

	dh1, err := crypto.DH(alicePriv, bundle.IdentityKey)
	if err != nil {
		fmt.Println("[ALICE] Error computing DH1:", err)
		os.Exit(1)
	}

	dh2, err := crypto.DH(alicePriv, bundle.SignedPreKey)
	if err != nil {
		fmt.Println("[ALICE] Error computing DH2:", err)
		os.Exit(1)
	}

	dh3, err := crypto.DH(alicePriv, bundle.OneTimePreKey)
	if err != nil {
		fmt.Println("[ALICE] Error computing DH3:", err)
		os.Exit(1)
	}

	combined := append([]byte{}, dh1...)
	combined = append(combined, dh2...)
	combined = append(combined, dh3...)

	shared, err := crypto.HKDF(combined, nil, "x3dh-simplified", 32)
	if err != nil {
		fmt.Println("[ALICE] Error deriving shared secret:", err)
		os.Exit(1)
	}

	sendRatchet, err := ratchet.NewRatchet(shared, bundle.SignedPreKey)
	if err != nil {
		fmt.Println("[ALICE] Error initializing send ratchet:", err)
		os.Exit(1)
	}

	recvRatchet, err := ratchet.NewRatchet(shared, bundle.SignedPreKey)
	if err != nil {
		fmt.Println("[ALICE] Error initializing receive ratchet:", err)
		os.Exit(1)
	}

	var mu sync.Mutex

	go func() {
		for {
			resp, err := http.Get("http://localhost:8080/fetch_secure?user=alice")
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
			msgKey, err := recvRatchet.NextMessageKey()
			mu.Unlock()

			if err != nil {
				fmt.Println("[ALICE] Receive key derivation error:", err)
				continue
			}

			plaintext, err := crypto.Decrypt(msgKey, msg.Nonce, msg.Ciphertext, nil)
			if err != nil {
				fmt.Println("[ALICE] Decryption failed:", err)
				continue
			}

			fmt.Printf("\n[ALICE] Bob: %s\n", string(plaintext))
			fmt.Print("[ALICE] You: ")
		}
	}()

	fmt.Println("[ALICE] Secure chat ready. Type /quit to exit.")
	reader := bufio.NewReader(os.Stdin)

	for {
		fmt.Print("[ALICE] You: ")

		text, err := reader.ReadString('\n')
		if err != nil {
			fmt.Println("[ALICE] Input error:", err)
			continue
		}

		text = strings.TrimSpace(text)
		if text == "" {
			continue
		}

		if text == "/quit" {
			fmt.Println("[ALICE] Exiting.")
			return
		}

		mu.Lock()
		msgKey, err := sendRatchet.NextMessageKey()
		mu.Unlock()

		if err != nil {
			fmt.Println("[ALICE] Send key derivation error:", err)
			continue
		}

		nonce, ciphertext, err := crypto.Encrypt(msgKey, []byte(text), nil)
		if err != nil {
			fmt.Println("[ALICE] Encryption error:", err)
			continue
		}

		msg := SecureMessage{
			FromIdentity: alicePub,
			EphemeralKey: alicePub,
			Nonce:        nonce,
			Ciphertext:   ciphertext,
		}

		data, err := json.Marshal(msg)
		if err != nil {
			fmt.Println("[ALICE] JSON encode error:", err)
			continue
		}

		sendResp, err := http.Post(
			"http://localhost:8080/send_secure?to=bob",
			"application/json",
			bytes.NewBuffer(data),
		)
		if err != nil {
			fmt.Println("[ALICE] Send error:", err)
			continue
		}

		body, _ := io.ReadAll(sendResp.Body)
		sendResp.Body.Close()

		if sendResp.StatusCode != http.StatusOK {
			fmt.Println("[ALICE] Server rejected message:", sendResp.Status, string(body))
			continue
		}

		fmt.Println("[ALICE] Message sent.")
	}
}
