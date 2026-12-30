namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Strings = Org.BouncyCastle.Utilities.Strings;

/*
 * Generic literal data packet.
 */
public partial class LiteralDataPacket : InputStreamPacket {
	internal int format;

	internal byte[] fileName;

	internal long modDate;

	internal LiteralDataPacket(BcpgInputStream @in) : this(@in, false) {
	}

	internal LiteralDataPacket(BcpgInputStream @in, bool newPacketFormat) : base(@in, IPacketTags.LITERAL_DATA, newPacketFormat) {
		format = @in.Read();
		int l = @in.Read();
		if (l < 0) {
			throw new MalformedPacketException("File name size cannot be negative.");
		}
		fileName = new byte[l];
		for (int i = 0; i != fileName.Length; i++) {
			int ch = @in.Read();
			if (ch < 0) {
				throw new System.IO.IOException("literal data truncated in header");
			}
			fileName[i] = (byte)ch;
		}
		modDate = StreamUtilities.ReadTime(@in);
		if (modDate < 0) {
			throw new System.IO.IOException("literal data truncated in header");
		}
	}

	/*
	 * Return the format tag of the data packet.
	 */
	public virtual int Format {
		get {
			return format;
		}
	}

	/*
	 * Return the modification time for the file (milliseconds at second level precision).
	 */
	public virtual long ModificationTime {
		get {
			return modDate;
		}
	}

	/*
	 * Return the file name associated with the data packet, decoded as UTF-8.
	 * <p>
	 * The file name is advisory and is read before any integrity check on the message, so it need not be valid
	 * UTF-8; a malformed sequence is decoded as U+FFFD rather than causing an exception. Use
	 * {@link #getRawFileName()} for the exact bytes.
	 * </p>
	 */
	public virtual string FileName {
		get {
			return Strings.FromUtf8ByteArray(fileName, true);
		}
	}

	/*
	 * Return the file name as an uninterpreted byte array.
	 */
	public virtual byte[] GetRawFileName() {
		return Arrays.Clone(fileName);
	}
}
