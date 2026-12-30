namespace Org.BouncyCastle.Bcpg.Sig;

using Org.BouncyCastle.Sharpen;
using ISignatureSubpacketTags = Org.BouncyCastle.Bcpg.ISignatureSubpacketTags;
using SignatureSubpacket = Org.BouncyCastle.Bcpg.SignatureSubpacket;

/*
 * Signature Subpacket containing the number of seconds after the signatures creation
 * time after which the signature expires.
 *
 * @see <a href="https://datatracker.ietf.org/doc/html/rfc4880#section-5.2.3.10">
 *     RFC4880 - Signature Expiration Time</a>
 * @see <a href="https://www.rfc-editor.org/rfc/rfc9580.html#name-signature-expiration-time">
 *     RFC9580 - Signature Expiration Time</a>
 */
public partial class SignatureExpirationTime : SignatureSubpacket {
	/*
	 * @deprecated Will be removed
	 */
	protected static byte[] TimeToBytes(long t) {
		return Utilities.TimeToBytes(t);
	}

	public SignatureExpirationTime(bool critical, bool isLongLength, byte[] data) : base((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.EXPIRE_TIME), critical, isLongLength, Utilities.CheckTimeData(data)) {
	}

	public SignatureExpirationTime(bool critical, long seconds) : base((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.EXPIRE_TIME), critical, false, Utilities.TimeToBytes(seconds)) {
	}

	/*
	 * return time in seconds before signature expires after creation time.
	 */
	public virtual long Time {
		get {
			return Utilities.TimeFromBytes(data);
		}
	}
}
