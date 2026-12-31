namespace Org.BouncyCastle.Bcpg.Sig;

using Org.BouncyCastle.Sharpen;
using SignatureSubpacket = Org.BouncyCastle.Bcpg.SignatureSubpacket;

/// <summary>
/// Signature Subpacket containing algorithm preferences of the key holder's implementation.
/// This class is used to implement:
/// </summary>
/// <seealso href="https://www.rfc-editor.org/rfc/rfc9580.html#name-preferred-symmetric-ciphers"/>
/// <seealso href="https://www.rfc-editor.org/rfc/rfc9580.html#name-preferred-hash-algorithms"/>
/// <seealso href="https://www.rfc-editor.org/rfc/rfc9580.html#name-preferred-compression-algor"/>
/// <seealso href="https://datatracker.ietf.org/doc/html/rfc4880#section-5.2.3.7"/>
/// <seealso href="https://datatracker.ietf.org/doc/html/rfc4880#section-5.2.3.8"/>
/// <seealso href="https://datatracker.ietf.org/doc/html/rfc4880#section-5.2.3.9"/>
/// <remarks>
/// <list type="bullet">
///     <item><description>Preferred Hash Algorithms</description></item>
///     <item><description>Preferred Symmetric Key Algorithms</description></item>
///     <item><description>Preferred Compression Algorithms</description></item>
/// </list>
/// </remarks>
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

	public virtual int[] Preferences {
		get {
			int[] v = new int[data.Length];
			for (int i = 0; i != v.Length; i++) {
				v[i] = data[i] & 0xff;
			}
			return v;
		}
	}
}
