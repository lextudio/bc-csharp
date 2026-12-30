namespace Org.BouncyCastle.Bcpg.Sig;

using Org.BouncyCastle.Sharpen;
using ISignatureSubpacketTags = Org.BouncyCastle.Bcpg.ISignatureSubpacketTags;
using Integers = Org.BouncyCastle.Utilities.Integers;
using SignatureSubpacket = Org.BouncyCastle.Bcpg.SignatureSubpacket;

/*
 * Signature Subpacket encoding the capabilities / intended uses of a key.
 *
 * @see <a href="https://datatracker.ietf.org/doc/html/rfc4880#section-5.2.3.21">
 *     RFC4880 - Key Flags</a>
 * @see <a href="https://www.rfc-editor.org/rfc/rfc9580.html#name-key-flags">
 *     RFC9580 - Key Flags</a>
 */
public partial class KeyFlags : SignatureSubpacket {
	/*
	 * This key may be used to make User ID certifications (signature type IDs 0x10-0x13)
	 * or direct key signatures (signature type ID 0x1F) over other peoples keys.
	 */
	public const int CertifyOther = 0x01;

	/*
	 * This key may be used to sign data.
	 */
	public const int SignData = 0x02;

	/*
	 * This key may be used to encrypt communications.
	 */
	public const int EncryptComms = 0x04;

	/*
	 * This key may be used to encrypt storage.
	 */
	public const int EncryptStorage = 0x08;

	/*
	 * The private component of this key may have been split by a secret-sharing mechanism.
	 */
	public const int Split = 0x10;

	/*
	 * This key may be used for authentication.
	 */
	public const int Authentication = 0x20;

	/*
	 * The private component of this key may be in the possession of more than one person.
	 */
	public const int Shared = 0x80;

	private static int DataToFlags(byte[] data) {
		int flags = 0;
		int bytes = JavaMath.Min(4, data.Length);
		for (int i = 0; i < bytes; ++i) {
			flags |= (data[i] & 0xFF) << (i * 8);
		}
		return flags;
	}

	private static byte[] FlagsToData(int flags) {
		int bits = Integers.BitLength(flags);
		int bytes = (bits + 7) / 8;
		byte[] data = new byte[bytes];
		for (int i = 0; i < bytes; ++i) {
			data[i] = (byte)(flags >> (i * 8));
		}
		return data;
	}

	public KeyFlags(bool critical, bool isLongLength, byte[] data) : base((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.KEY_FLAGS), critical, isLongLength, data) {
	}

	public KeyFlags(bool critical, int flags) : base((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.KEY_FLAGS), critical, false, FlagsToData(flags)) {
	}

	/*
	 * Return the flag values contained in the first 4 octets (note: at the moment
	 * the standard only uses the first one).
	 *
	 * @return flag values.
	 */
	public virtual int Flags {
		get {
			return DataToFlags(data);
		}
	}
}
