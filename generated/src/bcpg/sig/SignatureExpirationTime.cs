namespace Org.BouncyCastle.Bcpg.Sig;

using Org.BouncyCastle.Sharpen;
using ISignatureSubpacketTags = Org.BouncyCastle.Bcpg.ISignatureSubpacketTags;
using SignatureSubpacket = Org.BouncyCastle.Bcpg.SignatureSubpacket;

/// <summary>
/// Signature Subpacket containing the number of seconds after the signatures creation
/// time after which the signature expires.
/// </summary>
/// <seealso href="https://datatracker.ietf.org/doc/html/rfc4880#section-5.2.3.10"/>
/// <seealso href="https://www.rfc-editor.org/rfc/rfc9580.html#name-signature-expiration-time"/>
public partial class SignatureExpirationTime : SignatureSubpacket {
	/// <remarks>Deprecated. Will be removed</remarks>
	protected static byte[] TimeToBytes(long t) {
		return Utilities.TimeToBytes(t);
	}

	public SignatureExpirationTime(bool critical, bool isLongLength, byte[] data) : base((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.ExpireTime), critical, isLongLength, Utilities.CheckTimeData(data)) {
	}

	public SignatureExpirationTime(bool critical, long seconds) : base((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.ExpireTime), critical, false, Utilities.TimeToBytes(seconds)) {
	}

	/// <summary>return time in seconds before signature expires after creation time.</summary>
	public virtual long Time {
		get {
			return Utilities.TimeFromBytes(data);
		}
	}
}
