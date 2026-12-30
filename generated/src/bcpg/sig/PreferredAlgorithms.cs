namespace Org.BouncyCastle.Bcpg.Sig;

using Org.BouncyCastle.Sharpen;
using SignatureSubpacket = Org.BouncyCastle.Bcpg.SignatureSubpacket;

/*
 * Signature Subpacket containing algorithm preferences of the key holder's implementation.
 * This class is used to implement:
 * <ul>
 *     <li>Preferred Hash Algorithms</li>
 *     <li>Preferred Symmetric Key Algorithms</li>
 *     <li>Preferred Compression Algorithms</li>
 * </ul>
 *
 * @see <a href="https://www.rfc-editor.org/rfc/rfc9580.html#name-preferred-symmetric-ciphers">
 *     RFC9580 - Preferred Symmetric Ciphers for v1 SEIPD</a>
 * @see <a href="https://www.rfc-editor.org/rfc/rfc9580.html#name-preferred-hash-algorithms">
 *     RFC9580 - Preferred Hash Algorithms</a>
 * @see <a href="https://www.rfc-editor.org/rfc/rfc9580.html#name-preferred-compression-algor">
 *     RFC9580 - Preferred Compression Algorithms</a>
 * @see <a href="https://datatracker.ietf.org/doc/html/rfc4880#section-5.2.3.7">
 *     RFC4880 - Preferred Symmetric Algorithms</a>
 * @see <a href="https://datatracker.ietf.org/doc/html/rfc4880#section-5.2.3.8">
 *     RFC4880 - Preferred Hash Algorithms</a>
 * @see <a href="https://datatracker.ietf.org/doc/html/rfc4880#section-5.2.3.9">
 *     RFC4880 - Preferred Compression Algorithms</a>
 */
public partial class PreferredAlgorithms : SignatureSubpacket {
	protected static byte[] IntToByteArray(int[] v) {
		byte[] data = new byte[v.Length];
		for (int i = 0; i != v.Length; i++) {
			data[i] = (byte)v[i];
		}
		return data;
	}

	public PreferredAlgorithms(global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag type, bool critical, bool isLongLength, byte[] data) : base((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(((int)type)), critical, isLongLength, data) {
		int type_ = ((int)type);
	}

	public PreferredAlgorithms(global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag type, bool critical, int[] preferences) : base((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(((int)type)), critical, false, IntToByteArray(preferences)) {
		int type_ = ((int)type);
	}

	public virtual int[] GetPreferences() {
		int[] v = new int[data.Length];
		for (int i = 0; i != v.Length; i++) {
			v[i] = data[i] & 0xff;
		}
		return v;
	}
}
