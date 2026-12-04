// Package engine is the transfer core: durable transfer state, scheduling, chunked upload and download
// with per-chunk checksums, bounded workers and memory, retries, bandwidth limits and watch folders.
package engine

import (
	"errors"
	"time"

	"xfer/internal/audit"
	"xfer/internal/backend"
	"xfer/internal/policy"
	"xfer/internal/retry"
)

const (
	StateQueued    = "queued"
	StateRunning   = "running"
	StatePaused    = "paused"
	StateCompleted = "completed"
	StateFailed    = "failed"
	StateCancelled = "cancelled"
)

func terminal(s string) bool { return s == StateCompleted || s == StateFailed || s == StateCancelled }

var (
	ErrQueueFull = errors.New("too many transfers queued")
	ErrNotFound  = errors.New("no such transfer")
	ErrForbidden = errors.New("not permitted by policy")
)

type Transfer struct {
	ID         string    `json:"id"`
	Kind       string    `json:"kind"` // upload | download
	Path       string    `json:"path"` // upload: source file; download: destination directory
	Name       string    `json:"name"`
	State      string    `json:"state"`
	Error      string    `json:"error,omitempty"`
	ObjectID   string    `json:"object_id,omitempty"`
	Size       int64     `json:"size"`
	ChunkSize  int64     `json:"chunk_size"`
	PartsTotal int       `json:"parts_total"`
	PartsDone  int       `json:"parts_done"`
	BytesDone  int64     `json:"bytes_done"`
	Checksum   string    `json:"checksum,omitempty"`
	Created    time.Time `json:"created"`
	Updated    time.Time `json:"updated"`
	ExpiresAt  time.Time `json:"expires_at,omitempty"`
	// PlannedExpiresAt (uploads) is the deadline planned when the transfer was created, never raised. Source
	// deletion is refused once it or ExpiresAt has passed, and without it. Records written before revision 6
	// lack it: replay carries it forward from the transfer's creation record where the journal still has
	// that record (see carryPlannedExpiry).
	PlannedExpiresAt time.Time `json:"planned_expires_at,omitzero"`
	// PlanKnown (uploads) marks PlannedExpiresAt as recorded by a release from revision 8 on, at creation or
	// carried from trusted evidence. Earlier releases never wrote it; replay discards an unmarked plan except
	// in the creation record's shape, because revision 6 saved plans derived from ambiguous legacy rows.
	PlanKnown    bool   `json:"plan_known,omitempty"`
	Owner        string `json:"owner,omitempty"`
	Crashes      int    `json:"crashes,omitempty"`
	SrcMtimeNs   int64  `json:"src_mtime_ns,omitempty"`
	DeleteSource bool   `json:"delete_source,omitempty"`
	Overwrite    bool   `json:"overwrite,omitempty"`
	IdemKey      string `json:"idem_key,omitempty"`
	MoveTo       string `json:"move_to,omitempty"`
	// PostPending is durable before the source is deleted or moved: the upload is finalized and verified
	// (Checksum set) and only the post-action remains. A restart resumes the post-action, never the upload.
	PostPending bool `json:"post_pending,omitempty"`
	// SrcDirID (uploads with a post-action) is the identity (device and inode; Unix) of the source's directory,
	// durable with the pending post-action. A retry syncs that directory only if the directory now at its path
	// is still the same one; otherwise the post-action stays pending.
	SrcDirID string `json:"src_dir_id,omitempty"`
	// StagedID (downloads) is the identity (device, inode, size and mtime; Unix) of the verified, synced staging file, durable
	// before that file is given its final name. Replay adopts a destination only if it is this same file and
	// re-hashes to the object, so a lost completed record never strands, and never adopts, another file.
	StagedID string `json:"staged_id,omitempty"`

	parts map[int]string // part number -> sha256 hex, durable via journal
	// durable is the transfer's last record written to the journal and durState its state; compaction
	// snapshots durable, so an in-memory state whose record failed never becomes durable by compaction.
	durable  []byte
	durState string
}

func (t *Transfer) clone() *Transfer {
	c := *t
	c.parts, c.durable = nil, nil
	return &c
}

type UploadReq struct {
	Path         string
	Name         string
	ExpiresIn    time.Duration
	DeleteSource bool
	Owner        string
	IdemKey      string
	ChunkSize    int64
	moveTo       string // internal: set by automations (post=move)
}

type DownloadReq struct {
	ObjectID  string
	DestDir   string
	Name      string
	Owner     string
	IdemKey   string
	Overwrite bool
}

type Plan struct {
	Path         string    `json:"path"`
	Name         string    `json:"name"`
	Size         int64     `json:"size"`
	ChunkSize    int64     `json:"chunk_size"`
	Parts        int       `json:"parts"`
	ExpiresAt    time.Time `json:"expires_at"`
	DeleteSource bool      `json:"delete_source"`
}

type Config struct {
	StateDir string
	Backend  backend.Backend
	Guard    *policy.Guard
	Limits   policy.Limits
	Audit    *audit.Logger

	Workers        int
	MaxActive      int   // transfers running at once
	MaxQueued      int   // queued + running cap
	MemoryBudget   int64 // bytes of chunk buffers in flight
	BufferChunkMax int64 // chunks larger than this are streamed with a hash pass instead of buffered
	ChunkSize      int64
	UploadBPS      int64
	DownloadBPS    int64
	Retry          retry.Policy
	StallTimeout   time.Duration

	AutoResume        bool
	MaxCrashes        int
	CleanupAfter      time.Duration
	CompactBytes      int64
	DefaultExpiry     time.Duration
	MaxExpiry         time.Duration
	AllowSourceDelete bool
	AllowRemoteDelete bool
	MaxAutomationScan int
}

type Stats struct {
	Active          int    `json:"active"`
	Queued          int    `json:"queued"`
	Workers         int    `json:"workers"`
	WorkersBusy     int64  `json:"workers_busy"`
	MemoryBudget    int64  `json:"memory_budget"`
	BufferBytes     int64  `json:"buffer_bytes_in_use"`
	PeakBufferBytes int64  `json:"peak_buffer_bytes"`
	BytesUploaded   int64  `json:"bytes_uploaded"`
	BytesDownloaded int64  `json:"bytes_downloaded"`
	PartRetries     int64  `json:"part_retries"`
	HeapAlloc       uint64 `json:"heap_alloc_bytes"`
	Goroutines      int    `json:"goroutines"`
	JournalBytes    int64  `json:"journal_bytes"`
}

type Settings struct {
	Workers     int   `json:"workers"`
	UploadBPS   int64 `json:"upload_bps"`
	DownloadBPS int64 `json:"download_bps"`
	MaxActive   int   `json:"max_active"`
	ChunkSize   int64 `json:"chunk_size"`
}
