package pipeline

// Re-read successful context after provider waiting, while a failed refresh
// remains the result of this chunk's attempt. Consumption records its durable
// outage delay without fetching the same unavailable evidence a second time.
func (memo sourceRefreshMemo) clearSuccessful() {
	for key, result := range memo {
		if result.err == nil {
			delete(memo, key)
		}
	}
}
