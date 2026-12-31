namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Strings = Org.BouncyCastle.Utilities.Strings;

/// <summary>Generic literal data packet.</summary>
public partial class LiteralDataPacket : InputStreamPacket {
	internal int format;

	internal byte[] fileName;

	internal long modDate;

	internal LiteralDataPacket(BcpgInputStream @in) : this(@in, false) {
	}

	internal LiteralDataPacket(BcpgInputStream @in, bool newPacketFormat) : base(@in, IPacketTags.LiteralData, newPacketFormat) {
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

	/// <summary>Return the format tag of the data packet.</summary>
	public virtual int Format {
		get {
			return format;
		}
	}

	/// <summary>Return the modification time for the file (milliseconds at second level precision).</summary>
	public virtual long ModificationTime {
		get {
			return modDate;
		}
	}

	/// <summary>Return the file name associated with the data packet, decoded as UTF-8.</summary>
	/// <remarks>
	/// The file name is advisory and is read before any integrity check on the message, so it need not be valid
	/// UTF-8; a malformed sequence is decoded as U+FFFD rather than causing an exception. Use
	/// <see cref="LiteralDataPacket.RawFileName"/> for the exact bytes.
	/// </remarks>
	public virtual string FileName {
		get {
			return Strings.FromUtf8ByteArray(fileName, true);
		}
	}

	/// <summary>Return the file name as an uninterpreted byte array.</summary>
	public virtual byte[] RawFileName {
		get {
			return Arrays.Clone(fileName);
		}
	}
}
