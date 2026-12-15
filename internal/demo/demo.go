// Package demo writes a small fictional project, in stages, for the
// dashboard demo. Every credential in it is assembled at run time from a
// provider prefix and hash-derived noise: none is valid, none passes a
// provider checksum, and none is stored whole in this repository. Hosts
// use example.com and the RFC 5737 documentation address ranges.
package demo

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Project is the name of the demo project.
const Project = "storefront"

// Stages are the demo history steps, oldest first; Write(dir, i) leaves
// the tree as it was after step i.
var Stages = []string{
	"initial import",
	"settings module",
	"payments and notifications",
	"deploy key and frontend config",
	"rotate the payment key",
}

const (
	base62 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	upper  = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
	hexset = "0123456789abcdef"
)

// noise derives n characters from alphabet, deterministically from seed.
func noise(seed, alphabet string, n int) string {
	var b strings.Builder
	sum := sha256.Sum256([]byte("secretsweep-demo/" + seed))
	for b.Len() < n {
		for _, c := range sum {
			if b.Len() == n {
				break
			}
			b.WriteByte(alphabet[int(c)%len(alphabet)])
		}
		sum = sha256.Sum256(sum[:])
	}
	return b.String()
}

// Prefixes are split so that no provider pattern appears in this file.
var (
	awsID    = "AK" + "IA" + noise("aws-id", upper, 16)
	awsKey   = noise("aws-key", base62+"/+", 40)
	ghToken  = "gh" + "p_" + noise("gh", base62, 36)
	stripe   = "sk" + "_li" + "ve_" + noise("stripe", base62, 32)
	slackHk  = "https://hooks.slack" + ".com/services/T" + noise("slack-t", upper, 9) + "/B" + noise("slack-b", upper, 9) + "/" + noise("slack-k", base62, 24)
	gKey     = "A" + "Iza" + noise("google", base62+"-_", 35)
	npmTok   = "np" + "m_" + noise("npm", base62, 36)
	sgKey    = "S" + "G." + noise("sg1", base62, 22) + "." + noise("sg2", base62, 43)
	jwtTok   = "ey" + "J" + noise("jwt1", base62, 30) + ".ey" + "J" + noise("jwt2", base62, 48) + "." + noise("jwt3", base62+"-_", 43)
	dbPass   = noise("db", base62, 14)
	ciPass   = noise("ci", base62, 18)
	signing  = noise("signing", base62, 40)
	checksum = noise("sum", hexset, 64)
	pemTag   = "OPENSSH " + "PRIVATE KEY"
)

func pemBody() string {
	var b strings.Builder
	for i := 0; i < 6; i++ {
		b.WriteString(noise(fmt.Sprint("pem", i), base62+"+/", 70))
		b.WriteByte('\n')
	}
	b.WriteString(noise("pem-tail", base62+"+/", 22) + "==\n")
	return b.String()
}

type file struct{ path, body string }

func files(stage int) []file {
	var fs []file
	add := func(path, body string) { fs = append(fs, file{path, body}) }

	add("README.md", `# storefront

A small demo shop used to show secretsweep. Nothing here is real.

## Running locally

    export AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE
    export AWS_SECRET_ACCESS_KEY=<your-secret-key>
    go run ./cmd/server

The API listens on http://127.0.0.1:8080 and talks to db.example.com.
`)
	add("cmd/server/main.go", `package main

import (
	"log"
	"net/http"
	"os"
)

func main() {
	addr := os.Getenv("ADDR")
	if addr == "" {
		addr = "127.0.0.1:8080"
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("/api/products", listProducts)
	log.Printf("storefront listening on %s", addr)
	log.Fatal(http.ListenAndServe(addr, mux))
}

func listProducts(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`+"`"+`[{"sku":"tea-01","name":"Green tea","price":450}]`+"`"+`))
}
`)
	add("config/app.yaml", `server:
  host: 203.0.113.10
  port: 8080
  read_timeout: 5s
database:
  host: db.example.com
  name: shop
  user: shop
  password: "${DB_PASSWORD}"
cache:
  host: 198.51.100.21
  ttl: 300
api:
  base_url: https://api.example.com/v1
  retries: 3
`)
	add(".env.example", `# Copy to .env and fill in real values. Never commit .env.
DB_PASSWORD=changeme
STRIPE_SECRET_KEY=`+"sk"+"_live_"+"YourKeyHere4f9Qa7Lm2Xc8Rt5Wb"+`
SLACK_WEBHOOK_URL=<webhook-url>
`)
	if stage < 1 {
		return fs
	}
	add("config/settings.py", `"""Runtime settings for the storefront workers."""
import os

DEBUG = os.getenv("DEBUG", "0") == "1"
ALLOWED_HOSTS = ["shop.example.com", "203.0.113.10"]

# Object storage for product images.
AWS_REGION = "eu-west-1"
AWS_ACCESS_KEY_ID = "`+awsID+`"
AWS_SECRET_ACCESS_KEY = "`+awsKey+`"
S3_BUCKET = "storefront-media"

DATABASE_URL = "postgres://shop:`+dbPass+`@db.example.com:5432/shop"
CACHE_URL = "redis://198.51.100.21:6379/0"

SESSION_COOKIE_SECURE = True
SESSION_TTL_SECONDS = 3600
`)
	add("docs/deploy.md", `# Deploying

1. Build the image: make image
2. Push it to the registry at registry.example.com
3. SSH to the app host, deploy@203.0.113.40, and run the update script.

The CI server pulls artifacts with:

    curl -fsSL https://ci:`+ciPass+`@ci.example.com/artifacts/latest.tar.gz

Rollbacks keep the previous three releases.
`)
	if stage < 2 {
		return fs
	}
	payKey := `"` + stripe + `"`
	if stage >= 4 {
		payKey = "process.env.STRIPE_SECRET_KEY"
	}
	add("web/payments.js", `// Server-side payment helper.
const Stripe = require("stripe");

const stripe = Stripe(`+payKey+`);

async function charge(order) {
  const intent = await stripe.paymentIntents.create({
    amount: order.totalCents,
    currency: "eur",
    metadata: { order: order.id },
  });
  return intent.client_secret;
}

async function refund(chargeId, cents) {
  return stripe.refunds.create({ charge: chargeId, amount: cents });
}

module.exports = { charge, refund };
`)
	add("internal/notify/slack.go", `package notify

import (
	"bytes"
	"encoding/json"
	"net/http"
	"time"
)

const webhook = "`+slackHk+`"

var client = &http.Client{Timeout: 5 * time.Second}

// OrderPlaced posts a short message to the sales channel.
func OrderPlaced(id string, cents int) error {
	body, _ := json.Marshal(map[string]string{
		"text": "order " + id + " placed",
	})
	resp, err := client.Post(webhook, "application/json", bytes.NewReader(body))
	if err != nil {
		return err
	}
	return resp.Body.Close()
}
`)
	add("scripts/release.sh", `#!/bin/sh
set -eu

VERSION="${1:?usage: release.sh vX.Y.Z}"
GITHUB_TOKEN=`+ghToken+`
export GITHUB_TOKEN

git tag "$VERSION"
git push origin "$VERSION"
echo "released $VERSION to 198.51.100.7"
`)
	if stage < 3 {
		return fs
	}
	add("deploy/keys/deploy_ed25519", "-----BEGIN "+pemTag+"-----\n"+pemBody()+"-----END "+pemTag+"-----\n")
	add("web/config.js", `// Public configuration for the browser bundle.
export const config = {
  apiBase: "https://api.example.com/v1",
  mapsKey: "`+gKey+`",
  currency: "EUR",
  locale: "en",
  // Session used by the design mock-ups.
  previewSession: "`+jwtTok+`",
  features: { wishlist: true, reviews: false },
};
`)
	add("config/signing.json", `{
  "issuer": "shop.example.com",
  "signing": "`+signing+`",
  "algorithm": "HS256",
  "bundle_sha256": "`+checksum+`",
  "rotate_days": 90
}
`)
	add("tests/fixtures/mailer_test.go", `package fixtures

import "testing"

const sendgrid = "`+sgKey+`"

func TestMailerConfig(t *testing.T) {
	if len(sendgrid) == 0 {
		t.Fatal("no key")
	}
}
`)
	if stage < 4 {
		return fs
	}
	add("web/.npmrc", "registry=https://registry.npmjs.org/\n//registry.npmjs.org/:_authToken="+npmTok+"\n")
	return fs
}

// Write lays out the demo project in dir as it was after the given stage.
func Write(dir string, stage int) error {
	if stage < 0 || stage >= len(Stages) {
		return fmt.Errorf("demo: stage %d out of range", stage)
	}
	for _, f := range files(stage) {
		p := filepath.Join(dir, filepath.FromSlash(f.path))
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			return err
		}
		if err := os.WriteFile(p, []byte(f.body), 0o600); err != nil {
			return err
		}
	}
	return nil
}
