package pipeline

import (
	"crypto/sha256"
	"encoding/hex"
	"log/slog"

	"github.com/craftedsignal/threat-bot/internal/scraper"
	"github.com/google/uuid"
)

type groundingCategory struct {
	Kind  string `json:"kind"`
	Field string `json:"field"`
}

// Only fixed categories are logged: model-generated field/kind values, source
// text, reasons and quotes are never emitted by this event.
func groundingFindingCategory(f GroundingFinding) groundingCategory {
	kind := "other"
	switch f.Kind {
	case groundingKindUnsupported, groundingKindOmission, groundingKindMaterialOmission:
		kind = f.Kind
	}
	field := "other"
	switch f.Field {
	case "title", "summary", "content", "affected_products", "affected_vendors", "cpes", "ttps", "severity", "recommendation", "action_plan.mitigation_plan", "action_plan.detection_plan", "exploitation_evidence.status":
		field = f.Field
	}
	return groundingCategory{Kind: kind, Field: field}
}

func logInitialGroundingAssessment(logger *slog.Logger, item scraper.RawItem, attempt string, result *GroundingResult) {
	const maxCategories = 32
	categories := make([]groundingCategory, 0, min(len(result.Findings), maxCategories))
	for _, finding := range result.Findings[:min(len(result.Findings), maxCategories)] {
		categories = append(categories, groundingFindingCategory(finding))
	}
	// An explicit upstream revision need not itself be a hash. Digest it so
	// this correlation token cannot contain source text or arbitrary bytes.
	revision := sha256.Sum256([]byte(item.ContentRevision()))
	source := sha256.Sum256([]byte(item.SourceID))
	safeAttempt := "unknown"
	if parsed, err := uuid.Parse(attempt); err == nil {
		safeAttempt = parsed.String()
	}
	logger.Info("grounding initial assessment", "source_id_sha256", hex.EncodeToString(source[:]),
		"source_revision_sha256", hex.EncodeToString(revision[:]), "attempt_id", safeAttempt,
		"grounded", result.Grounded, "finding_count", len(result.Issues),
		"unstructured_count", max(0, len(result.Issues)-len(result.Findings)),
		"categories_truncated", len(result.Findings) > maxCategories, "finding_categories", categories)
}
