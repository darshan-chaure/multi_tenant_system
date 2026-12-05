package httpx

import (
	"net/http/httptest"
	"testing"
)

func TestParsePage(t *testing.T) {
	for query, want := range map[string]Page{
		"": {1, 20}, "?page=3&page_size=10": {3, 10}, "?page=-1&page_size=5000": {1, 100},
	} {
		if got := ParsePage(httptest.NewRequest("GET", "/"+query, nil)); got != want {
			t.Errorf("%q: got %+v want %+v", query, got, want)
		}
	}
}

func TestLikeEscapes(t *testing.T) {
	if got := Like(`50%_a`); got != `%50\%\_a%` {
		t.Fatal(got)
	}
}
