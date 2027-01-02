package platform

import (
	"testing"

	"dingodocs/internal/db/dbtest"
)

// They change the session limits of the whole installation.
func TestMain(m *testing.M) { dbtest.Main(m) }
