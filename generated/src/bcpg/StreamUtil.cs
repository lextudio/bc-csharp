namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

internal partial class StreamUtilities {
	private static readonly long MAX_MEMORY = Runtime.GetRuntime().MaxMemory();

	/// <summary>Find out possible longest length, capped by available memory.</summary>
	/// <param name="in">input stream of interest</param>
	/// <returns>length calculation or MAX_VALUE.</returns>
	internal static int FindLimit(System.IO.Stream @in) {
		InputStream in_ = Org.BouncyCastle.Sharpen.InputStream.From(@in);
		// TODO: this can obviously be improved.
		if (in_ is ByteArrayInputStream) {
			return ((ByteArrayInputStream)in_).Available();
		}
		else if (in_ is FileInputStream) {
			try {
				FileChannel channel = ((FileInputStream)in_).GetChannel();
				long size = (channel != null) ? channel.Size() : Integer.MAX_VALUE;
				if (size < Integer.MAX_VALUE) {
					return (int)size;
				}
			}
			catch (System.IO.IOException e) {
				// ignore - they'll find out soon enough!
			}
		}
		if (MAX_MEMORY > Integer.MAX_VALUE) {
			return Integer.MAX_VALUE;
		}
		return (int)MAX_MEMORY;
	}

	internal static void WriteNewPacketLength(OutputStream @out, long bodyLen) {
		if (bodyLen < 192) {
			@out.Write((sbyte)((byte)bodyLen));
		}
		else if (bodyLen <= 8383) {
			bodyLen -= 192;
			@out.Write((sbyte)((byte)(((bodyLen >> 8) & 0xff) + 192)));
			@out.Write((sbyte)((byte)bodyLen));
		}
		else {
			@out.Write(0xff);
			WriteBodyLen(@out, bodyLen);
		}
	}

	internal static void WriteBodyLen(OutputStream @out, long bodyLen) {
		@out.Write((sbyte)((byte)(bodyLen >> 24)));
		@out.Write((sbyte)((byte)(bodyLen >> 16)));
		@out.Write((sbyte)((byte)(bodyLen >> 8)));
		@out.Write((sbyte)((byte)bodyLen));
	}

	internal static void WriteKeyID(BcpgOutputStream pOut, long keyID) {
		pOut.Write((sbyte)((byte)(keyID >> 56)));
		pOut.Write((sbyte)((byte)(keyID >> 48)));
		pOut.Write((sbyte)((byte)(keyID >> 40)));
		pOut.Write((sbyte)((byte)(keyID >> 32)));
		pOut.Write((sbyte)((byte)(keyID >> 24)));
		pOut.Write((sbyte)((byte)(keyID >> 16)));
		pOut.Write((sbyte)((byte)(keyID >> 8)));
		pOut.Write((sbyte)((byte)keyID));
	}

	internal static long ReadKeyID(BcpgInputStream @in) {
		long keyID = (long)@in.Read() << 56;
		keyID |= (long)@in.Read() << 48;
		keyID |= (long)@in.Read() << 40;
		keyID |= (long)@in.Read() << 32;
		keyID |= (long)@in.Read() << 24;
		keyID |= (long)@in.Read() << 16;
		keyID |= (long)@in.Read() << 8;
		return keyID | @in.Read();
	}

	internal static void WriteTime(BcpgOutputStream pOut, long time) {
		WriteSeconds(pOut, time / 1000);
	}

	internal static long ReadTime(BcpgInputStream @in) {
		return ReadSeconds(@in) * 1000L;
	}

	internal static void WriteSeconds(BcpgOutputStream pOut, long time) {
		Write4OctetLength(pOut, (int)time);
	}

	internal static long ReadSeconds(BcpgInputStream @in) {
		return ((long)Read4OctetLength(@in)) & 0xFFFFFFFFL;
	}

	internal static void Write2OctetLength(OutputStream pOut, int len) {
		pOut.Write(len >> 8);
		pOut.Write(len);
	}

	internal static int Read2OctetLength(InputStream @in) {
		return (@in.Read() << 8) | @in.Read();
	}

	internal static void Write4OctetLength(OutputStream pOut, int len) {
		pOut.Write(len >> 24);
		pOut.Write(len >> 16);
		pOut.Write(len >> 8);
		pOut.Write(len);
	}

	internal static int Read4OctetLength(InputStream @in) {
		return (@in.Read() << 24) | (@in.Read() << 16) | (@in.Read() << 8) | @in.Read();
	}

	internal static int flag_eof = 0;

	internal static int flag_isLongLength = 1;

	internal static int flag_partial = 2;

	/// <summary>
	/// Note: flags is an array of three boolean values:
	/// flags[0] indicates l is negative, flag for eof
	/// flags[1] indicates (is)longLength = true
	/// flags[2] indicate partial = true
	/// </summary>
	internal static int ReadBodyLen(InputStream @in, bool[] flags) {
		Arrays.Fill(flags, false);
		int l = @in.Read();
		int bodyLen = -1;
		if (l < 0) {
			flags[flag_eof] = true;
		}
		if (l < 192) {
			bodyLen = l;
		}
		else if (l <= 223) {
			bodyLen = ((l - 192) << 8) + (@in.Read()) + 192;
		}
		else if (l == 255) {
			flags[flag_isLongLength] = true;
			bodyLen = Read4OctetLength(@in);
		}
		else {
			flags[flag_partial] = true;
			bodyLen = 1 << (l & 0x1f);
		}
		return bodyLen;
	}

	internal static void Write8OctetLength(OutputStream pOut, long len) {
		pOut.Write((int)(len >> 56));
		pOut.Write((int)(len >> 48));
		pOut.Write((int)(len >> 40));
		pOut.Write((int)(len >> 32));
		pOut.Write((int)(len >> 24));
		pOut.Write((int)(len >> 16));
		pOut.Write((int)(len >> 8));
		pOut.Write((int)len);
	}

	internal static long Read8OctetLength(InputStream @in) {
		return ((long)@in.Read() << 56) | ((long)@in.Read() << 48) | ((long)@in.Read() << 40) | ((long)@in.Read() << 32) | ((long)@in.Read() << 24) | ((long)@in.Read() << 16) | ((long)@in.Read() << 8) | ((long)@in.Read());
	}
}
