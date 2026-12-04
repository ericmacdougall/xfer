package backend

import "testing"

// Known-answer vector computed independently (Python hashlib): the tree hash is SHA-256 over the
// concatenated raw 32-byte part digests, in part order — not over their hex text.
func TestTreeHashKnownAnswer(t *testing.T) {
	p1 := "0543cf94c5dce225bc7708829029e777b6a73381cda354ca07bd81199e4ddcca" // sha256("part-1")
	p2 := "2bb41b3bc344d2a5c1f31d662d86d78d7e98198b1eef7be3209d4f85da4ef14d" // sha256("part-2")
	got, err := TreeHash([]string{p1, p2})
	if err != nil || got != "0d75ec137ea8846511c43637536f52d6ccbc4fc3d930606bb9739b6f3aaca4cc" {
		t.Fatalf("TreeHash(p1,p2) = %s, %v", got, err)
	}
	rev, err := TreeHash([]string{p2, p1})
	if err != nil || rev != "da9036645ea4471998417a6c70a7d9b73c605d1fe8417d3f1762dc587f563f46" {
		t.Fatalf("TreeHash(p2,p1) = %s, %v (order must matter)", rev, err)
	}
	if _, err := TreeHash([]string{p1[:62]}); err == nil {
		t.Fatal("short digest accepted")
	}
}
