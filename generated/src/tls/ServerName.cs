namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;

/// <summary>
/// RFC 6066 3. Server Name Indication
///
/// Current implementation uses this guidance: "For backward compatibility, all future data
/// structures associated with new NameTypes MUST begin with a 16-bit length field. TLS MAY treat
/// provided server names as opaque data and pass the names and types to the application."
///
/// RFC 6066 specifies ASCII encoding for host_name (possibly using A-labels for IDNs), but note that
/// the previous version (RFC 4366) specified UTF-8 encoding (see RFC 6066 Appendix A). For maximum
/// compatibility, it is recommended that client code tolerate receiving UTF-8 from the peer, but
/// only generate ASCII itself.
/// </summary>
public sealed partial class ServerName {
	private readonly short nameType;

	private readonly byte[] nameData;

	public ServerName(short nameType, byte[] nameData) {
		if (!TlsUtilities.IsValidUint8(nameType)) {
			throw new System.ArgumentException("'nameType' must be from 0 to 255");
		}
		if (null == nameData) {
			throw new System.ArgumentNullException(null, "'nameData' cannot be null");
		}
		if (nameData.Length < 1 || !TlsUtilities.IsValidUint16(nameData.Length)) {
			throw new System.ArgumentException("'nameData' must have length from 1 to 65535");
		}
		this.nameType = nameType;
		this.nameData = nameData;
	}

	public short NameType {
		get {
			return nameType;
		}
	}

	public byte[] NameData {
		get {
			return nameData;
		}
	}

	/// <summary>Encode this <see cref="ServerName"/> to an <c>OutputStream</c>.</summary>
	/// <param name="output">the <c>OutputStream</c> to encode to.</param>
	/// <remarks>Throws <c>IOException</c></remarks>
	public void Encode(System.IO.Stream output) {
		OutputStream output_ = Org.BouncyCastle.Sharpen.OutputStream.From(output);
		TlsUtilities.WriteUint8(nameType, output_);
		TlsUtilities.WriteOpaque16(nameData, output_);
	}

	/// <summary>Parse a <see cref="ServerName"/> from an <c>InputStream</c>.</summary>
	/// <param name="input">the <c>InputStream</c> to parse from.</param>
	/// <returns>a <see cref="ServerName"/> object.</returns>
	/// <remarks>Throws <c>IOException</c></remarks>
	public static ServerName Parse(System.IO.Stream input) {
		InputStream input_ = Org.BouncyCastle.Sharpen.InputStream.From(input);
		short name_type = TlsUtilities.ReadUint8(input_);
		byte[] nameData = TlsUtilities.ReadOpaque16(input_, 1);
		return new ServerName(name_type, nameData);
	}
}
