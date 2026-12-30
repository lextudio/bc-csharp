namespace Org.BouncyCastle.Cbor.C509;

using Org.BouncyCastle.Sharpen;
using CborDecoder = Org.BouncyCastle.Cbor.CborDecoder;
using CborEncoder = Org.BouncyCastle.Cbor.CborEncoder;
using CborType = Org.BouncyCastle.Cbor.CborType;

/*
 * The COSE_C509 structure (Section 3.4 of draft-ietf-cose-cbor-encoded-cert-21):
 * <pre>
 * COSE_C509 = C509CertData / [ 2* C509CertData ]
 * C509CertData = bytes .cbor C509Certificate
 * </pre>
 * a single certificate, or an array of two or more, each wrapped in a byte string so
 * a parser can skip over individual certificates.
 */
public sealed partial class Cosec509 {
	/*
	 * Encode a bag or chain of certificates as a COSE_C509 structure. One certificate
	 * is encoded as a bare C509CertData; two or more as an array.
	 */
	public static byte[] Encode(C509Certificate[] certificates) {
		ByteArrayOutputStream bOut = new ByteArrayOutputStream();
		EncodeTo(new CborEncoder(bOut), certificates);
		return bOut.ToByteArray();
	}

	internal static void EncodeTo(CborEncoder @out, C509Certificate[] certificates) {
		if (certificates.Length == 0) {
			throw new System.ArgumentException("COSE_C509 must hold at least one certificate");
		}
		if (certificates.Length == 1) {
			@out.WriteByteString(certificates[0].GetEncoded());
			return;
		}
		@out.WriteArrayHeader(certificates.Length);
		for (int i = 0; i != certificates.Length; i++) {
			@out.WriteByteString(certificates[i].GetEncoded());
		}
	}

	/*
	 * Decode a COSE_C509 structure.
	 */
	public static C509Certificate[] Decode(byte[] encoding) {
		CborDecoder @in = new CborDecoder(encoding);
		C509Certificate[] certificates = Decode(@in);
		@in.ExpectEnd();
		return certificates;
	}

	internal static C509Certificate[] Decode(CborDecoder @in) {
		if (@in.PeekMajorType() == CborType.BYTE_STRING) {
			return new C509Certificate[] { C509Certificate.GetInstance(@in.ReadByteString()) };
		}
		int count = @in.ReadArrayHeader();
		if (count < 2) {
			throw new System.IO.IOException("COSE_C509 array must hold at least 2 certificates");
		}
		C509Certificate[] certificates = new C509Certificate[count];
		for (int i = 0; i != count; i++) {
			certificates[i] = C509Certificate.GetInstance(@in.ReadByteString());
		}
		return certificates;
	}

	private Cosec509() {
	}
}
