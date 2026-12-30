namespace Org.BouncyCastle.Bcpg.Sig;

using Org.BouncyCastle.Sharpen;
using ISignatureSubpacketTags = Org.BouncyCastle.Bcpg.ISignatureSubpacketTags;
using SignatureSubpacket = Org.BouncyCastle.Bcpg.SignatureSubpacket;

/*
 * Signature Subpacket encoding custom notations.
 * Notations are key-value pairs.
 *
 * @see <a href="https://datatracker.ietf.org/doc/html/rfc4880#section-5.2.3.16">
 *     RFC4880 - Notation Data</a>
 * @see <a href="https://www.rfc-editor.org/rfc/rfc9580.html#name-notation-data">
 *     RFC9580 - Notation Data</a>
 */
public partial class NotationData : SignatureSubpacket {
	public const int HeaderFlagLength = 4;

	public const int HeaderNameLength = 2;

	public const int HeaderValueLength = 2;

	public NotationData(bool critical, bool isLongLength, byte[] data) : base((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.NOTATION_DATA), critical, isLongLength, VerifyData(data)) {
	}

	public NotationData(bool critical, bool humanReadable, string notationName, string notationValue) : base((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.NOTATION_DATA), critical, false, CreateData(humanReadable, notationName, notationValue)) {
	}

	private static byte[] VerifyData(byte[] data) {
		if (data.Length < 8) {
			throw new System.ArgumentException("Malformed notation data encoding (too short): " + data.Length);
		}
		int nameLength = (((data[HeaderFlagLength] & 0xff) << 8) + (data[HeaderFlagLength + 1] & 0xff));
		int valueLength = (((data[HeaderFlagLength + HeaderNameLength] & 0xff) << 8) + (data[HeaderFlagLength + HeaderNameLength + 1] & 0xff));
		if (nameLength + valueLength + HeaderFlagLength + HeaderNameLength + HeaderValueLength > data.Length) {
			throw new System.ArgumentException("Malformed notation data encoding.");
		}
		return data;
	}

	private static byte[] CreateData(bool humanReadable, string notationName, string notationValue) {
		ByteArrayOutputStream @out = new ByteArrayOutputStream();
		//        (4 octets of flags, 2 octets of name length (M),
		//        2 octets of value length (N),
		//        M octets of name data,
		//        N octets of value data)
		// flags
		@out.Write(humanReadable ? 0x80 : 0x00);
		@out.Write(0x0);
		@out.Write(0x0);
		@out.Write(0x0);
		byte[] nameData;
		byte[] valueData = null;
		int nameLength;
		int valueLength;
		nameData = global::Org.BouncyCastle.Utilities.Strings.ToUtf8ByteArray(notationName);
		nameLength = JavaMath.Min(nameData.Length, 0xFFFF);
		if (nameLength != nameData.Length) {
			throw new System.ArgumentException("notationName exceeds maximum length.");
		}
		valueData = global::Org.BouncyCastle.Utilities.Strings.ToUtf8ByteArray(notationValue);
		valueLength = JavaMath.Min(valueData.Length, 0xFFFF);
		if (valueLength != valueData.Length) {
			throw new System.ArgumentException("notationValue exceeds maximum length.");
		}
		// name length
		@out.Write((nameLength >>> 8) & 0xFF);
		@out.Write((nameLength >>> 0) & 0xFF);
		// value length
		@out.Write((valueLength >>> 8) & 0xFF);
		@out.Write((valueLength >>> 0) & 0xFF);
		// name
		@out.Write(nameData, 0, nameLength);
		// value
		@out.Write(valueData, 0, valueLength);
		return @out.ToByteArray();
	}

	public virtual bool IsHumanReadable {
		get {
			return (data[0] & 0x80) != 0;
		}
	}

	public virtual string GetNotationName() {
		int nameLength = (((data[HeaderFlagLength] & 0xff) << 8) + (data[HeaderFlagLength + 1] & 0xff));
		byte[] bName = new byte[nameLength];
		JavaSystem.Arraycopy(data, HeaderFlagLength + HeaderNameLength + HeaderValueLength, bName, 0, nameLength);
		return global::Org.BouncyCastle.Utilities.Strings.FromUtf8ByteArray(bName);
	}

	public virtual string GetNotationValue() {
		return global::Org.BouncyCastle.Utilities.Strings.FromUtf8ByteArray(GetNotationValueBytes());
	}

	public virtual byte[] GetNotationValueBytes() {
		int nameLength = (((data[HeaderFlagLength] & 0xff) << 8) + (data[HeaderFlagLength + 1] & 0xff));
		int valueLength = (((data[HeaderFlagLength + HeaderNameLength] & 0xff) << 8) + (data[HeaderFlagLength + HeaderNameLength + 1] & 0xff));
		byte[] bValue = new byte[valueLength];
		JavaSystem.Arraycopy(data, HeaderFlagLength + HeaderNameLength + HeaderValueLength + nameLength, bValue, 0, valueLength);
		return bValue;
	}
}
