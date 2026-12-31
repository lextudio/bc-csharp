namespace Org.BouncyCastle.Bcpg.Sig;

using Org.BouncyCastle.Sharpen;
using ISignatureSubpacketTags = Org.BouncyCastle.Bcpg.ISignatureSubpacketTags;
using SignatureSubpacket = Org.BouncyCastle.Bcpg.SignatureSubpacket;

/// <summary>
/// Signature Subpacket containing the number of seconds after the key's creation date, after which the key expires.
/// The special value of <c>0</c> means that the key never expires.
/// </summary>
/// <seealso href="https://datatracker.ietf.org/doc/html/rfc4880#section-5.2.3.6"/>
/// <seealso href="https://www.rfc-editor.org/rfc/rfc9580.html#name-key-expiration-time"/>
public partial class KeyExpirationTime : SignatureSubpacket {
	/// <remarks>Deprecated. Will be removed</remarks>
	protected static byte[] TimeToBytes(long t) {
		return Utilities.TimeToBytes(t);
	}

	public KeyExpirationTime(bool critical, bool isLongLength, byte[] data) : base((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.KeyExpireTime), critical, isLongLength, Utilities.CheckTimeData(data)) {
	}

	public KeyExpirationTime(bool critical, long seconds) : base((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.KeyExpireTime), critical, false, Utilities.TimeToBytes(seconds)) {
	}

	/// <summary>Return the number of seconds after creation time a key is valid for.</summary>
	/// <returns>second count for key validity.</returns>
	public virtual long Time {
		get {
			return Utilities.TimeFromBytes(data);
		}
	}
}
