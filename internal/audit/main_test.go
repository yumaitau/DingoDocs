package audit

import (
	"testing"

	"dingodocs/internal/db/dbtest"
)

// They look at the delivery queue as a whole.
func TestMain(m *testing.M) { dbtest.Main(m) }
