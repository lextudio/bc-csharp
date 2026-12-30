namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;

internal partial class DLFactory {
	internal static readonly DLSequence EMPTY_SEQUENCE = new DLSequence();

	internal static readonly DLSet EMPTY_SET = new DLSet();

	internal static DLSequence CreateSequence(Asn1EncodableVector v) {
		if (v.Count < 1) {
			return EMPTY_SEQUENCE;
		}
		return new DLSequence(v);
	}

	internal static DLSet CreateSet(Asn1EncodableVector v) {
		if (v.Count < 1) {
			return EMPTY_SET;
		}
		return new DLSet(v);
	}
}
