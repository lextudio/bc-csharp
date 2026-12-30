namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;

internal partial class BerFactory {
	internal static readonly BerSequence EMPTY_SEQUENCE = new BerSequence();

	internal static readonly BerSet EMPTY_SET = new BerSet();

	internal static BerSequence CreateSequence(Asn1EncodableVector v) {
		if (v.Count < 1) {
			return EMPTY_SEQUENCE;
		}
		return new BerSequence(v);
	}

	internal static BerSet CreateSet(Asn1EncodableVector v) {
		if (v.Count < 1) {
			return EMPTY_SET;
		}
		return new BerSet(v);
	}
}
