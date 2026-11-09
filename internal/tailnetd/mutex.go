package tailnetd

import "sync"

// nodeMutex guards one node's tsnet server across join, status and leave.
type nodeMutex = sync.Mutex
