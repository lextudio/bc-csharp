namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;
using BcpgInputStream = Org.BouncyCastle.Bcpg.BcpgInputStream;
using IPacketTags = Org.BouncyCastle.Bcpg.IPacketTags;
using LiteralDataPacket = Org.BouncyCastle.Bcpg.LiteralDataPacket;
using Packet = Org.BouncyCastle.Bcpg.Packet;

/*
 * A single literal data packet in a PGP object stream.
 */
public partial class PgpLiteralData {
	/* Format tag for binary literal data */
	public const char Binary = 'b';

	/* Format tag for textual literal data */
	public const char Text = 't';

	/* Format tag for UTF-8 encoded textual literal data */
	public const char Utf8 = 'u';

	/* Format tag for MIME message bodies */
	public const char Mime = 'm';

	/*
	 * The special name indicating a "for your eyes only" packet.
	 */
	public const string Console = "_CONSOLE";

	/*
	 * The special time for a modification time of "now" or
	 * the present time.
	 */
	public static readonly Date NowDate = new Date(0L);

	internal LiteralDataPacket data;

	/*
	 * Construct a PGP LiteralData carrier from the passed in byte array.
	 *
	 * @param encData an encoding of PGP literal data.
	 * @throws IOException if an error occurs reading from the PGP input.
	 */
	public PgpLiteralData(byte[] encData) : this(Utilities.CreateBcpgInputStream(new ByteArrayInputStream(encData), (global::Org.BouncyCastle.Bcpg.PacketTag)(IPacketTags.LITERAL_DATA))) {
	}

	/*
	 * Construct a PGP LiteralData carrier from the passed in input stream.
	 *
	 * @param inStream an input stream containing an encoding of PGP literal data.
	 * @throws IOException if an error occurs reading from the PGP input.
	 */
	public PgpLiteralData(System.IO.Stream inStream) : this(Utilities.CreateBcpgInputStream(Org.BouncyCastle.Sharpen.InputStream.From(inStream), (global::Org.BouncyCastle.Bcpg.PacketTag)(IPacketTags.LITERAL_DATA))) {
		InputStream inStream_ = Org.BouncyCastle.Sharpen.InputStream.From(inStream);
	}

	/*
	 * Construct a PGP LiteralData carrier from the passed in BCPG input stream.
	 *
	 * @param pIn a BCPG input stream containing an encoded PGP literal data structure.
	 * @throws IOException if an error occurs reading from the PGP input.
	 */
	public PgpLiteralData(BcpgInputStream pIn) {
		Packet packet = pIn.ReadPacket();
		if (!(packet is LiteralDataPacket)) {
			throw new System.IO.IOException("unexpected packet in stream: " + packet);
		}
		data = (LiteralDataPacket)packet;
	}

	/*
	 * Return the format of the data packet. One of {@link #BINARY}, {@link #TEXT}, {@link #MIME} or {@link #UTF8}
	 */
	public virtual int Format {
		get {
			return data.Format;
		}
	}

	/*
	 * Return the file name associated with the data packet, decoded as UTF-8. A file name that is not valid
	 * UTF-8 has each malformed sequence decoded as U+FFFD rather than causing an exception; use
	 * {@link #getRawFileName()} for the exact bytes.
	 */
	public virtual string FileName {
		get {
			return data.FileName;
		}
	}

	/*
	 * Return the file name as an uninterpreted (UTF-8 encoded) byte array.
	 */
	public virtual byte[] GetRawFileName() {
		return data.GetRawFileName();
	}

	/*
	 * Return the modification time for the file (at second level precision).
	 */
	public virtual System.DateTime ModificationTime {
		get {
			return Org.BouncyCastle.Sharpen.NetTypes.ToDateTime(new Date(data.ModificationTime));
		}
	}

	/*
	 * Return the raw input stream for the data packet.
	 */
	public virtual System.IO.Stream GetInputStream() {
		return data.GetInputStream();
	}

	/*
	 * Return the input stream representing the data stream.
	 * Equivalent to {@link #getInputStream()}.
	 */
	public virtual System.IO.Stream GetDataStream() {
		return Org.BouncyCastle.Sharpen.InputStream.From(this.GetInputStream());
	}
}
