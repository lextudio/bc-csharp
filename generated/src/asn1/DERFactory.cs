namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;

internal partial class DerFactory {
	internal static readonly DerSequence EMPTY_SEQUENCE = new DerSequence();

	internal static readonly DerSet EMPTY_SET = new DerSet();

	internal static DerSequence CreateSequence(Asn1EncodableVector v) {
		if (v.Count < 1) {
			return EMPTY_SEQUENCE;
		}
		return new DerSequence(v);
	}

	internal static DerSet CreateSet(Asn1EncodableVector v) {
		if (v.Count < 1) {
			return EMPTY_SET;
		}
		return new DerSet(v);
	}
}
