namespace Org.BouncyCastle.Gpg.Keybox;

using Org.BouncyCastle.Sharpen;

/// <summary>
/// Wraps an existing ByteArrayBuffer with support for unsigned int reads.
/// Method names in the nomenclature of the spec.
/// </summary>
internal partial class KeyBoxByteBuffer {
	private readonly ByteBuffer buffer;

	public KeyBoxByteBuffer(ByteBuffer buffer) {
		this.buffer = buffer;
	}

	internal static KeyBoxByteBuffer Wrap(object src) {
		if (src == null) {
			return null;
		}
		else if (src is KeyBoxByteBuffer) {
			return (KeyBoxByteBuffer)src;
		}
		else if (src is ByteBuffer) {
			return new KeyBoxByteBuffer((ByteBuffer)src);
		}
		else if (src is byte[]) {
			return Wrap(ByteBuffer.Wrap((byte[])src));
		}
		else if (src is ByteArrayOutputStream) {
			return Wrap(((ByteArrayOutputStream)src).ToByteArray());
		}
		else if (src is InputStream) {
			ByteArrayOutputStream bos = new ByteArrayOutputStream();
			byte[] buf = new byte[4096];
			int i;
			while ((i = ((InputStream)src).ReadInto(buf)) >= 0) {
				bos.Write(buf, 0, i);
			}
			bos.Flush();
			bos.Close();
			return Wrap(bos);
		}
		throw new System.InvalidOperationException("Could not convert " + src.GetType().GetCanonicalName() + " to KeyBoxByteBuffer");
	}

	public virtual int Size() {
		return this.buffer.Limit() - 20;
	}

	public virtual byte[] RangeOf(int start, int end) {
		// end is checked on its own: end - start overflows to a positive value when end is
		// sufficiently negative (start = 1, end = Integer.MIN_VALUE wraps to Integer.MAX_VALUE),
		// which cleared this guard and the limit check below and reached new byte[end - start].
		if (end < 0 || end - start < 0 || start < 0) {
			throw new System.ArgumentException("invalid range " + start + ":" + end);
		}
		if (end > buffer.Limit()) {
			throw new System.ArgumentException("range exceeds buffer remaining");
		}
		int p = buffer.Position();
		((Buffer)buffer).Position(start);
		byte[] data = new byte[end - start];
		buffer.Get(data);
		((Buffer)buffer).Position(p);
		return data;
	}

	public virtual bool HasRemaining() {
		return buffer.HasRemaining();
	}

	public virtual int Remaining() {
		return buffer.Remaining();
	}

	public virtual int Position() {
		return buffer.Position();
	}

	public virtual void Position(int p) {
		((Buffer)buffer).Position(p);
	}

	public virtual int U16() {
		return (U8() << 8) | U8();
	}

	public virtual long U32() {
		// mask to the unsigned 32-bit range: the value is assembled in int arithmetic, so without
		// the mask a field with bit 31 set would be sign-extended to a negative long on widening.
		return ((U8() << 24) | (U8() << 16) | (U8() << 8) | U8()) & 0xFFFFFFFFL;
	}

	public virtual int U8() {
		return ((int)(sbyte)buffer.Get() & 0xFF);
	}

	public virtual void Consume(int size) {
		if (size > Remaining()) {
			throw new System.ArgumentException("size exceeds buffer remaining");
		}
		while (--size >= 0) {
			buffer.Get();
		}
	}

	public virtual byte[] BN(int size) {
		if (size < 0) {
			throw new System.ArgumentException("size less than 0");
		}
		if (size > Remaining()) {
			throw new System.ArgumentException("size exceeds buffer remaining");
		}
		byte[] b = new byte[size];
		buffer.Get(b);
		return b;
	}

	public virtual ByteBuffer GetBuffer() {
		return buffer;
	}
}
