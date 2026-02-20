package main

import (
	"context"
	"fmt"
	"log"
	"net/http"

	"github.com/coreos/go-oidc"
	"golang.org/x/oauth2"
)

var (
	clientID     = "payrall"
	clientSecret = "nYBUiqz3icoLC4xqqz9w39a3UVKSey5E"
	redirectURL  = "http://localhost:3000/callback"
	issuer       = "http://localhost:8080/realms/payrall"
)

var (
	provider     *oidc.Provider
	oauth2Config oauth2.Config
	verifier     *oidc.IDTokenVerifier
)

func main() {
	ctx := context.Background()

	var err error
	provider, err = oidc.NewProvider(ctx, issuer)
	if err != nil {
		log.Fatal(err)
	}

	oauth2Config = oauth2.Config{
		ClientID:     clientID,
		ClientSecret: clientSecret,
		Endpoint:     provider.Endpoint(),
		RedirectURL:  redirectURL,
		Scopes:       []string{oidc.ScopeOpenID, "profile", "email"},
	}

	verifier = provider.Verifier(&oidc.Config{ClientID: clientID})

	http.HandleFunc("/", home)
	http.HandleFunc("/login", login)
	http.HandleFunc("/callback", callback)
	http.HandleFunc("/protected", authMiddleware(protected))

	fmt.Println("Server running at http://localhost:3000")
	http.ListenAndServe(":3000", nil)
}

func home(w http.ResponseWriter, r *http.Request) {
	fmt.Fprintf(w, `<a href="/login">Login</a>`)
}

func login(w http.ResponseWriter, r *http.Request) {
	url := oauth2Config.AuthCodeURL("state")
	http.Redirect(w, r, url, http.StatusFound)
}

func callback(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()

	code := r.URL.Query().Get("code")

	token, err := oauth2Config.Exchange(ctx, code)
	if err != nil {
		http.Error(w, "Token exchange failed", 500)
		return
	}

	idToken, err := verifier.Verify(ctx, token.Extra("id_token").(string))
	if err != nil {
		http.Error(w, "Invalid token", 401)
		return
	}

	fmt.Fprintf(w, "Login success!\n\nToken:\n%s", idToken)
}

func authMiddleware(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {

		authHeader := r.Header.Get("Authorization")
		if authHeader == "" {
			http.Error(w, "Missing token", 401)
			return
		}

		token := authHeader[len("Bearer "):]

		_, err := verifier.Verify(r.Context(), token)
		if err != nil {
			http.Error(w, "Invalid token", 401)
			return
		}

		next(w, r)
	}
}

func protected(w http.ResponseWriter, r *http.Request) {
	fmt.Fprintf(w, "You accessed protected API 🎉")
}