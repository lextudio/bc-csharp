namespace Org.BouncyCastle.Bcpg.Sig;

using Org.BouncyCastle.Sharpen;
using ISignatureSubpacketTags = Org.BouncyCastle.Bcpg.ISignatureSubpacketTags;
using Integers = Org.BouncyCastle.Utilities.Integers;
using SignatureSubpacket = Org.BouncyCastle.Bcpg.SignatureSubpacket;

/// <summary>Signature Subpacket encoding the capabilities / intended uses of a key.</summary>
/// <seealso href="https://datatracker.ietf.org/doc/html/rfc4880#section-5.2.3.21"/>
/// <seealso href="https://www.rfc-editor.org/rfc/rfc9580.html#name-key-flags"/>
public partial class KeyFlags : SignatureSubpacket {
	/// <summary>
	/// This key may be used to make User ID certifications (signature type IDs 0x10-0x13)
	/// or direct key signatures (signature type ID 0x1F) over other peoples keys.
	/// </summary>
	public const int CertifyOther = 0x01;

	/// <summary>This key may be used to sign data.</summary>
	public const int SignData = 0x02;

	/// <summary>This key may be used to encrypt communications.</summary>
	public const int EncryptComms = 0x04;

	/// <summary>This key may be used to encrypt storage.</summary>
	public const int EncryptStorage = 0x08;

	/// <summary>The private component of this key may have been split by a secret-sharing mechanism.</summary>
	public const int Split = 0x10;

	/// <summary>This key may be used for authentication.</summary>
	public const int Authentication = 0x20;

	/// <summary>The private component of this key may be in the possession of more than one person.</summary>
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

	public KeyFlags(bool critical, bool isLongLength, byte[] data) : base((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.KeyFlags), critical, isLongLength, data) {
	}

	public KeyFlags(bool critical, int flags) : base((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.KeyFlags), critical, false, FlagsToData(flags)) {
	}

	/// <summary>
	/// Return the flag values contained in the first 4 octets (note: at the moment
	/// the standard only uses the first one).
	/// </summary>
	/// <returns>flag values.</returns>
	public virtual int Flags {
		get {
			return DataToFlags(data);
		}
	}
}
