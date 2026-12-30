namespace Org.BouncyCastle.Bcpg.Sig;

using Org.BouncyCastle.Sharpen;
using ISignatureSubpacketTags = Org.BouncyCastle.Bcpg.ISignatureSubpacketTags;
using SignatureSubpacket = Org.BouncyCastle.Bcpg.SignatureSubpacket;

/*
 * Signature Subpacket containing the number of seconds after the key's creation date, after which the key expires.
 * The special value of {@code 0} means that the key never expires.
 *
 * @see <a href="https://datatracker.ietf.org/doc/html/rfc4880#section-5.2.3.6">
 *     RFC4880 - Key Expiration Time</a>
 * @see <a href="https://www.rfc-editor.org/rfc/rfc9580.html#name-key-expiration-time">
 *     RFC9580 - Key Expiration Time</a>
 */
public partial class KeyExpirationTime : SignatureSubpacket {
	/*
	 * @deprecated Will be removed
	 */
	protected static byte[] TimeToBytes(long t) {
		return Utilities.TimeToBytes(t);
	}

	public KeyExpirationTime(bool critical, bool isLongLength, byte[] data) : base((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.KEY_EXPIRE_TIME), critical, isLongLength, Utilities.CheckTimeData(data)) {
	}

	public KeyExpirationTime(bool critical, long seconds) : base((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.KEY_EXPIRE_TIME), critical, false, Utilities.TimeToBytes(seconds)) {
	}

	/*
	 * Return the number of seconds after creation time a key is valid for.
	 *
	 * @return second count for key validity.
	 */
	public virtual long Time {
		get {
			return Utilities.TimeFromBytes(data);
		}
	}
}
