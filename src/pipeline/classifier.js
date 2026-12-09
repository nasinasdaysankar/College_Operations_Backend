import { config } from '../config.js';
import { db } from '../db/index.js';
import { taxonomyRepo } from '../db/taxonomyRepo.js';

/**
 * Semantic / keyword candidate narrowing against active DB taxonomy.
 * Never uses filename alone — operates strictly on extracted & normalized text.
 */
export function scoreTaxonomyCandidates(compactText, categories) {
  const lower = compactText.toLowerCase();
  return categories
    .map((cat) => {
      let hits = 0;
      const matchedKeywords = [];
      const kws = Array.isArray(cat.keywords) && cat.keywords.length > 0
        ? cat.keywords
        : [cat.name.toLowerCase(), cat.code.toLowerCase()];

      for (const kw of kws) {
        const cleanKw = String(kw).trim().toLowerCase();
        if (!cleanKw) continue;
        if (lower.includes(cleanKw)) {
          hits += cleanKw.includes(' ') ? 2 : 1;
          matchedKeywords.push(cleanKw);
        }
      }
      if (lower.includes(cat.name.toLowerCase())) {
        hits += 2;
        matchedKeywords.push(cat.name.toLowerCase());
      }
      return { ...cat, hits, matchedKeywords: [...new Set(matchedKeywords)] };
    })
    .sort((a, b) => b.hits - a.hits);
}

async function classifyWithGemini(compactText, candidates) {
  const endpoint = `https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent?key=${config.geminiApiKey}`;
  const candidateList = candidates
    .map((c) => `id="${c.id}" | name="${c.name}" | code="${c.code}" | type="${c.category_type}"`)
    .join('\n');

  const prompt = `Classify this college academic document into ONE of the exact candidate category IDs below.
You MUST choose an exact "categoryId" from the list. Do NOT invent new IDs or folders.
Return ONLY valid JSON: {"categoryId": "...", "documentType": "...", "confidence": 0.0-1.0, "naacCriterion": "Criterion X" or null, "reasoning": "..."}

CANDIDATE CATEGORIES:
${candidateList}

DOCUMENT COMPACT TEXT:
${compactText}`;

  const res = await fetch(endpoint, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      contents: [{ parts: [{ text: prompt }] }],
      generationConfig: { responseMimeType: 'application/json', temperature: 0.1 },
    }),
  });
  if (!res.ok) throw new Error(`Gemini API ${res.status}`);
  const data = await res.json();
  const raw = data?.candidates?.[0]?.content?.parts?.[0]?.text || '{}';
  return JSON.parse(raw);
}

/**
 * Validates AI classification output against actual active DB category IDs.
 * Rejects any invented/unknown categoryId.
 */
export function validateAiCategoryResponse(aiResponse, validCategories) {
  if (!aiResponse || typeof aiResponse.categoryId !== 'string') return null;
  const matched = validCategories.find((c) => c.id === aiResponse.categoryId && c.is_active);
  if (!matched) return null;
  return {
    categoryId: matched.id,
    folderId: matched.folder_id || null,
    category: matched.name,
    documentType: aiResponse.documentType || matched.category_type || 'Academic Document',
    confidence: Math.min(1, Math.max(0, Number(aiResponse.confidence) || 0.75)),
    naacCriterion: aiResponse.naacCriterion || null,
    reasoning: aiResponse.reasoning || 'Validated AI taxonomy classification',
  };
}

export async function classifyDocument(compactText, textHash, entities = {}, { collegeId = null } = {}) {
  const start = performance.now();
  const { version: taxonomyVersion, categories } = await taxonomyRepo.getActiveTaxonomyForClassification(collegeId);

  if (!compactText || compactText.trim().length < 15) {
    return {
      categoryId: null,
      folderId: null,
      category: 'Uncategorized',
      documentType: 'Unreadable / Needs Review',
      confidence: 0,
      naacCriterion: entities.naacCriterion || null,
      alternatives: [],
      taxonomyVersion,
      provider: 'none',
      reasoning: 'Insufficient extracted text for automated classification.',
      classificationDurationMs: Math.round(performance.now() - start),
    };
  }

  const cacheKey = `${textHash}:${collegeId || 'global'}:${taxonomyVersion}`;
  const cached = await db.getClassificationCache(cacheKey);
  if (cached) {
    const matchedCat = categories.find((c) => c.name === cached.category);
    if (matchedCat || cached.category === 'Uncategorized') {
      return {
        categoryId: matchedCat ? matchedCat.id : null,
        folderId: matchedCat ? matchedCat.folder_id : null,
        category: cached.category,
        documentType: cached.document_type,
        confidence: cached.confidence,
        naacCriterion: cached.naac_criterion,
        alternatives: [],
        taxonomyVersion,
        provider: `${cached.provider}:cache`,
        reasoning: cached.reasoning,
        classificationDurationMs: Math.round(performance.now() - start),
      };
    }
  }

  const scored = scoreTaxonomyCandidates(compactText, categories);
  const topCandidates = scored.slice(0, 5);
  const alternatives = topCandidates.slice(1, 3).map((c) => ({ id: c.id, name: c.name, hits: c.hits }));

  let result = null;
  let provider = 'taxonomy-semantic';

  if (config.geminiApiKey && topCandidates.length > 0) {
    try {
      const llmRaw = await classifyWithGemini(compactText, topCandidates);
      const validated = validateAiCategoryResponse(llmRaw, categories);
      if (validated) {
        result = {
          ...validated,
          naacCriterion: validated.naacCriterion || entities.naacCriterion || null,
        };
        provider = 'gemini-2.5-flash';
      }
    } catch {
      // Fall back to deterministic taxonomy matcher if Gemini fails or returns invalid ID
    }
  }

  if (!result) {
    const best = scored[0];
    if (!best || best.hits === 0) {
      result = {
        categoryId: null,
        folderId: null,
        category: 'Uncategorized',
        documentType: 'General Academic Document',
        confidence: 0.35,
        naacCriterion: entities.naacCriterion || null,
        reasoning: 'No active taxonomy keywords matched extracted text; manual confirmation required.',
      };
    } else {
      const confidence = Math.min(0.98, Number((0.55 + best.hits * 0.12).toFixed(2)));
      result = {
        categoryId: best.id,
        folderId: best.folder_id || null,
        category: best.name,
        documentType: best.category_type || 'Academic Document',
        confidence,
        naacCriterion: entities.naacCriterion || (best.code === 'NAAC' ? 'Criterion 1' : null),
        reasoning: `Matched taxonomy terms: ${best.matchedKeywords.join(', ')}`,
      };
    }
  }

  await db.setClassificationCache({
    cacheKey,
    textHash,
    taxonomyVersion,
    category: result.category,
    documentType: result.documentType,
    confidence: result.confidence,
    naacCriterion: result.naacCriterion,
    provider,
    reasoning: result.reasoning,
  });

  return {
    ...result,
    alternatives,
    taxonomyVersion,
    provider,
    classificationDurationMs: Math.round(performance.now() - start),
  };
}
