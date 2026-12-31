namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;

/// <summary>Stream that produces output based on the default encoding for the passed in objects.</summary>
public partial class Asn1OutputStream {
	public static Asn1OutputStream Create(System.IO.Stream @out) {
		OutputStream out_ = Org.BouncyCastle.Sharpen.OutputStream.From(@out);
		return new Asn1OutputStream(out_);
	}

	public static Asn1OutputStream Create(System.IO.Stream @out, string encoding) {
		OutputStream out_ = Org.BouncyCastle.Sharpen.OutputStream.From(@out);
		if (encoding.Equals(IAsn1Encoding.Der)) {
			return new DerOutputStream(out_);
		}
		else if (encoding.Equals(IAsn1Encoding.Dl)) {
			return new DLOutputStream(out_);
		}
		else {
			return new Asn1OutputStream(out_);
		}
	}

	private OutputStream os;

	internal Asn1OutputStream(OutputStream os) {
		this.os = os;
	}

	public virtual void Close() {
		os.Close();
	}

	public virtual void Flush() {
		os.Flush();
	}

	public void WriteObject(Asn1Encodable encodable) {
		if (null == encodable) {
			throw new System.IO.IOException("null object detected");
		}
		WritePrimitive(encodable.ToAsn1Object(), true);
		FlushInternal();
	}

	public void WriteObject(Asn1Object primitive) {
		if (null == primitive) {
			throw new System.IO.IOException("null object detected");
		}
		WritePrimitive(primitive, true);
		FlushInternal();
	}

	internal virtual void FlushInternal() {
		// Placeholder to support future internal buffering
	}

	internal virtual DerOutputStream GetDERSubStream() {
		return new DerOutputStream(os);
	}

	internal virtual DLOutputStream GetDLSubStream() {
		return new DLOutputStream(os);
	}

	internal void WriteDL(int length) {
		WriteDL(os, length);
	}

	internal void Write(int b) {
		os.Write(b);
	}

	internal void Write(byte[] bytes, int off, int len) {
		os.Write(bytes, off, len);
	}

	internal virtual void WriteElements(Asn1Encodable[] elements) {
		for (int i = 0, count = elements.Length; i < count; ++i) {
			elements[i].ToAsn1Object().Encode(this, true);
		}
	}

	internal void WriteEncodingDL(bool withID, int identifier, byte contents) {
		WriteIdentifier(withID, identifier);
		WriteDL(1);
		Write((sbyte)contents);
	}

	internal void WriteEncodingDL(bool withID, int identifier, byte[] contents) {
		WriteIdentifier(withID, identifier);
		WriteDL(contents.Length);
		Write(contents, 0, contents.Length);
	}

	internal void WriteEncodingDL(bool withID, int identifier, byte[] contents, int contentsOff, int contentsLen) {
		WriteIdentifier(withID, identifier);
		WriteDL(contentsLen);
		Write(contents, contentsOff, contentsLen);
	}

	internal void WriteEncodingDL(bool withID, int identifier, byte contentsPrefix, byte[] contents, int contentsOff, int contentsLen) {
		WriteIdentifier(withID, identifier);
		WriteDL(1 + contentsLen);
		Write((sbyte)contentsPrefix);
		Write(contents, contentsOff, contentsLen);
	}

	internal void WriteEncodingDL(bool withID, int identifier, byte[] contents, int contentsOff, int contentsLen, byte contentsSuffix) {
		WriteIdentifier(withID, identifier);
		WriteDL(contentsLen + 1);
		Write(contents, contentsOff, contentsLen);
		Write((sbyte)contentsSuffix);
	}

	internal void WriteEncodingDL(bool withID, int flags, int tag, byte[] contents) {
		WriteIdentifier(withID, flags, tag);
		WriteDL(contents.Length);
		Write(contents, 0, contents.Length);
	}

	internal void WriteEncodingIL(bool withID, int identifier, Asn1Encodable[] elements) {
		WriteIdentifier(withID, identifier);
		Write(0x80);
		WriteElements(elements);
		Write(0x00);
		Write(0x00);
	}

	internal void WriteIdentifier(bool withID, int identifier) {
		if (withID) {
			Write(identifier);
		}
	}

	internal void WriteIdentifier(bool withID, int flags, int tag) {
		if (withID) {
			WriteIdentifier(os, flags, tag);
		}
	}

	internal virtual void WritePrimitive(Asn1Object primitive, bool withID) {
		primitive.Encode(this, withID);
	}

	internal virtual void WritePrimitives(Asn1Object[] primitives) {
		for (int i = 0, count = primitives.Length; i < count; ++i) {
			primitives[i].Encode(this, true);
		}
	}

	internal static int GetLengthOfDL(int dl) {
		if (dl < 128) {
			return 1;
		}
		int length = 2;
		while ((dl >>>= 8) != 0) {
			++length;
		}
		return length;
	}

	internal static int GetLengthOfEncodingDL(bool withID, int contentsLength) {
		return (withID ? 1 : 0) + GetLengthOfDL(contentsLength) + contentsLength;
	}

	internal static int GetLengthOfIdentifier(int tag) {
		if (tag < 31) {
			return 1;
		}
		int length = 2;
		while ((tag >>>= 7) != 0) {
			++length;
		}
		return length;
	}

	internal static void WriteDL(OutputStream @out, int length) {
		if (length < 128) {
			@out.Write(length);
		}
		else {
			byte[] stack = new byte[5];
			int pos = stack.Length;
			do {
				stack[--pos] = (byte)length;
				length >>>= 8;
			} while (length != 0);
			int count = stack.Length - pos;
			stack[--pos] = (byte)(0x80 | count);
			@out.Write(stack, pos, count + 1);
		}
	}

	internal static void WriteIdentifier(OutputStream @out, int flags, int tag) {
		if (tag < 31) {
			@out.Write(flags | tag);
		}
		else {
			byte[] stack = new byte[6];
			int pos = stack.Length;
			stack[--pos] = (byte)(tag & 0x7F);
			while (tag > 127) {
				tag >>>= 7;
				stack[--pos] = (byte)(tag & 0x7F | 0x80);
			}
			stack[--pos] = (byte)(flags | 0x1F);
			@out.Write(stack, pos, stack.Length - pos);
		}
	}
}
