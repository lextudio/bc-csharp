namespace Org.BouncyCastle.Pqc.Crypto.Lms;

using Org.BouncyCastle.Sharpen;
using IEncodable = Org.BouncyCastle.Utilities.IEncodable;

/// <summary>Type to assist in build LMS messages.</summary>
public partial class Composer {
	private readonly ByteArrayOutputStream bos = new ByteArrayOutputStream();

	private Composer() {
	}

	public static Composer Compose() {
		return new Composer();
	}

	public virtual Composer U64Str(long n) {
		U32Str((int)(n >>> 32));
		U32Str((int)n);
		return this;
	}

	public virtual Composer U32Str(int n) {
		bos.Write((sbyte)((byte)(n >>> 24)));
		bos.Write((sbyte)((byte)(n >>> 16)));
		bos.Write((sbyte)((byte)(n >>> 8)));
		bos.Write((sbyte)((byte)n));
		return this;
	}

	public virtual Composer U16Str(int n) {
		n &= 0xFFFF;
		bos.Write((sbyte)((byte)(n >>> 8)));
		bos.Write((sbyte)((byte)n));
		return this;
	}

	public virtual Composer Bytes(IEncodable[] encodable) {
		try {
			foreach (IEncodable e in encodable) {
				bos.Write(e.GetEncoded());
			}
		}
		catch (System.Exception ex) when (!Org.BouncyCastle.Sharpen.Throwables.IsError(ex)) {
			throw new Org.BouncyCastle.Sharpen.RuntimeException(ex.Message, ex);
		}
		return this;
	}

	public virtual Composer Bytes(IEncodable encodable) {
		try {
			bos.Write(encodable.GetEncoded());
		}
		catch (System.Exception ex) when (!Org.BouncyCastle.Sharpen.Throwables.IsError(ex)) {
			throw new Org.BouncyCastle.Sharpen.RuntimeException(ex.Message, ex);
		}
		return this;
	}

	public virtual Composer Bytes(byte[][] arrays) {
		try {
			foreach (byte[] array in arrays) {
				bos.Write(array);
			}
		}
		catch (System.Exception ex) when (!Org.BouncyCastle.Sharpen.Throwables.IsError(ex)) {
			throw new Org.BouncyCastle.Sharpen.RuntimeException(ex.Message, ex);
		}
		return this;
	}

	public virtual Composer Bytes(byte[][] arrays, int start, int end) {
		try {
			int j = start;
			while (j < end) {
				bos.Write(arrays[j]);
				j++;
			}
		}
		catch (System.Exception ex) when (!Org.BouncyCastle.Sharpen.Throwables.IsError(ex)) {
			throw new Org.BouncyCastle.Sharpen.RuntimeException(ex.Message, ex);
		}
		return this;
	}

	public virtual Composer Bytes(byte[] array) {
		try {
			bos.Write(array);
		}
		catch (System.Exception ex) when (!Org.BouncyCastle.Sharpen.Throwables.IsError(ex)) {
			throw new Org.BouncyCastle.Sharpen.RuntimeException(ex.Message, ex);
		}
		return this;
	}

	public virtual Composer Bytes(byte[] array, int start, int len) {
		try {
			bos.Write(array, start, len);
		}
		catch (System.Exception ex) when (!Org.BouncyCastle.Sharpen.Throwables.IsError(ex)) {
			throw new Org.BouncyCastle.Sharpen.RuntimeException(ex.Message, ex);
		}
		return this;
	}

	public virtual byte[] Build() {
		return bos.ToByteArray();
	}

	public virtual Composer PadUntil(int v, int requiredLen) {
		while (bos.Size() < requiredLen) {
			bos.Write(v);
		}
		return this;
	}

	public virtual Composer Bool(bool v) {
		bos.Write(v ? 1 : 0);
		return this;
	}
}
