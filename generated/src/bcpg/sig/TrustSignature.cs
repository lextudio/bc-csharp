namespace Org.BouncyCastle.Bcpg.Sig;

using Org.BouncyCastle.Sharpen;
using ISignatureSubpacketTags = Org.BouncyCastle.Bcpg.ISignatureSubpacketTags;
using SignatureSubpacket = Org.BouncyCastle.Bcpg.SignatureSubpacket;

/*
 * Signature Subpacket encoding the level and amount of trust the issuer places into the certified key or identity.
 *
 * @see <a href="https://datatracker.ietf.org/doc/html/rfc4880#section-5.10">
 *     RFC4880 - Trust Packet</a>
 * @see <a href="https://www.rfc-editor.org/rfc/rfc9580.html#name-trust-signature">
 *     RFC9580 - Trust Signature</a>
 */
public partial class TrustSignature : SignatureSubpacket {
	private static byte[] IntToByteArray(int v1, int v2) {
		byte[] data = new byte[2];
		data[0] = (byte)v1;
		data[1] = (byte)v2;
		return data;
	}

	public TrustSignature(bool critical, bool isLongLength, byte[] data) : base((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.TRUST_SIG), critical, isLongLength, VerifyData(data)) {
	}

	public TrustSignature(bool critical, int depth, int trustAmount) : base((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.TRUST_SIG), critical, false, IntToByteArray(depth, trustAmount)) {
	}

	// RFC 9580 5.2.3.21: the Trust Signature body is 1 octet of depth followed by 1 octet
	// of trust amount, so at least two octets are required.
	private static byte[] VerifyData(byte[] data) {
		if (data.Length < 2) {
			throw new System.ArgumentException("Truncated trust signature subpacket");
		}
		return data;
	}

	public virtual int Depth {
		get {
			return data[0] & 0xff;
		}
	}

	public virtual int TrustAmount {
		get {
			return data[1] & 0xff;
		}
	}
}
