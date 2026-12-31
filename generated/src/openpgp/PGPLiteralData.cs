namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;
using BcpgInputStream = Org.BouncyCastle.Bcpg.BcpgInputStream;
using IPacketTags = Org.BouncyCastle.Bcpg.IPacketTags;
using LiteralDataPacket = Org.BouncyCastle.Bcpg.LiteralDataPacket;
using Packet = Org.BouncyCastle.Bcpg.Packet;

/// <summary>A single literal data packet in a PGP object stream.</summary>
public partial class PgpLiteralData {
	/// <summary>Format tag for binary literal data</summary>
	public const char Binary = 'b';

	/// <summary>Format tag for textual literal data</summary>
	public const char Text = 't';

	/// <summary>Format tag for UTF-8 encoded textual literal data</summary>
	public const char Utf8 = 'u';

	/// <summary>Format tag for MIME message bodies</summary>
	public const char Mime = 'm';

	/// <summary>The special name indicating a "for your eyes only" packet.</summary>
	public const string Console = "_CONSOLE";

	/// <summary>
	/// The special time for a modification time of "now" or
	/// the present time.
	/// </summary>
	public static readonly Date NowDate = new Date(0L);

	internal LiteralDataPacket data;

	/// <summary>Construct a PGP LiteralData carrier from the passed in byte array.</summary>
	/// <param name="encData">an encoding of PGP literal data.</param>
	/// <remarks>Throws <c>IOException</c> if an error occurs reading from the PGP input.</remarks>
	public PgpLiteralData(byte[] encData) : this(Utilities.CreateBcpgInputStream(new ByteArrayInputStream(encData), (global::Org.BouncyCastle.Bcpg.PacketTag)(IPacketTags.LiteralData))) {
	}

	/// <summary>Construct a PGP LiteralData carrier from the passed in input stream.</summary>
	/// <param name="inStream">an input stream containing an encoding of PGP literal data.</param>
	/// <remarks>Throws <c>IOException</c> if an error occurs reading from the PGP input.</remarks>
	public PgpLiteralData(System.IO.Stream inStream) : this(Utilities.CreateBcpgInputStream(Org.BouncyCastle.Sharpen.InputStream.From(inStream), (global::Org.BouncyCastle.Bcpg.PacketTag)(IPacketTags.LiteralData))) {
		InputStream inStream_ = Org.BouncyCastle.Sharpen.InputStream.From(inStream);
	}

	/// <summary>Construct a PGP LiteralData carrier from the passed in BCPG input stream.</summary>
	/// <param name="pIn">a BCPG input stream containing an encoded PGP literal data structure.</param>
	/// <remarks>Throws <c>IOException</c> if an error occurs reading from the PGP input.</remarks>
	public PgpLiteralData(BcpgInputStream pIn) {
		Packet packet = pIn.ReadPacket();
		if (!(packet is LiteralDataPacket)) {
			throw new System.IO.IOException("unexpected packet in stream: " + packet);
		}
		data = (LiteralDataPacket)packet;
	}

	/// <summary>
	/// Return the format of the data packet. One of <see cref="PgpLiteralData.Binary"/>, <see cref="PgpLiteralData.Text"/>, <see cref="PgpLiteralData.Mime"/> or <see cref="PgpLiteralData.Utf8"/>
	/// </summary>
	public virtual int Format {
		get {
			return data.Format;
		}
	}

	/// <summary>
	/// Return the file name associated with the data packet, decoded as UTF-8. A file name that is not valid
	/// UTF-8 has each malformed sequence decoded as U+FFFD rather than causing an exception; use
	/// <see cref="PgpLiteralData.RawFileName"/> for the exact bytes.
	/// </summary>
	public virtual string FileName {
		get {
			return data.FileName;
		}
	}

	/// <summary>Return the file name as an uninterpreted (UTF-8 encoded) byte array.</summary>
	public virtual byte[] RawFileName {
		get {
			return data.RawFileName;
		}
	}

	/// <summary>Return the modification time for the file (at second level precision).</summary>
	public virtual System.DateTime ModificationTime {
		get {
			return Org.BouncyCastle.Sharpen.NetTypes.ToDateTime(new Date(data.ModificationTime));
		}
	}

	/// <summary>Return the raw input stream for the data packet.</summary>
	public virtual System.IO.Stream InputStream {
		get {
			return data.InputStream;
		}
	}

	/// <summary>
	/// Return the input stream representing the data stream.
	/// Equivalent to <see cref="PgpLiteralData.InputStream"/>.
	/// </summary>
	public virtual System.IO.Stream DataStream {
		get {
			return Org.BouncyCastle.Sharpen.InputStream.From(this.InputStream);
		}
	}
}
