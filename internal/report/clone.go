package report

import "reflect"

// CloneFinding isolates mutable evidence from asynchronous live consumers.
func CloneFinding(f Finding) Finding {
	f.Paths = append([]string(nil), f.Paths...)
	f.Members = CloneFindings(f.Members)
	f.Remediation = append([]string(nil), f.Remediation...)
	f.MITRE = append([]MITREMapping(nil), f.MITRE...)
	if f.Hashes != nil {
		hashes := make(map[string]string, len(f.Hashes))
		for key, value := range f.Hashes {
			hashes[key] = value
		}
		f.Hashes = hashes
	}
	if f.Metadata != nil {
		f.Metadata = cloneCollection(reflect.ValueOf(f.Metadata)).Interface().(map[string]interface{})
	}
	if f.EvidenceRecord != nil {
		evidence := *f.EvidenceRecord
		evidence.CorroboratingSignals = append([]string(nil), evidence.CorroboratingSignals...)
		evidence.CorroborationDetails = append([]CorroboratingSignal(nil), evidence.CorroborationDetails...)
		evidence.ContributingDetectors = append([]string(nil), evidence.ContributingDetectors...)
		f.EvidenceRecord = &evidence
	}
	if f.Snippet != nil {
		snippet := *f.Snippet
		snippet.Lines = append([]SnippetLine(nil), snippet.Lines...)
		f.Snippet = &snippet
	}
	return f
}

// Metadata uses scalar values and typed maps/slices. Preserve their Go types
// while copying collections; JSON round trips would convert integer PIDs.
func cloneCollection(v reflect.Value) reflect.Value {
	switch v.Kind() {
	case reflect.Interface:
		if v.IsNil() {
			return v
		}
		out := reflect.New(v.Type()).Elem()
		out.Set(cloneCollection(v.Elem()))
		return out
	case reflect.Map:
		if v.IsNil() {
			return v
		}
		out := reflect.MakeMapWithSize(v.Type(), v.Len())
		iter := v.MapRange()
		for iter.Next() {
			out.SetMapIndex(iter.Key(), cloneCollection(iter.Value()))
		}
		return out
	case reflect.Slice:
		if v.IsNil() {
			return v
		}
		out := reflect.MakeSlice(v.Type(), v.Len(), v.Len())
		for i := 0; i < v.Len(); i++ {
			out.Index(i).Set(cloneCollection(v.Index(i)))
		}
		return out
	default:
		return v
	}
}

func CloneFindings(findings []Finding) []Finding {
	if findings == nil {
		return nil
	}
	out := make([]Finding, len(findings))
	for i, f := range findings {
		out[i] = CloneFinding(f)
	}
	return out
}
