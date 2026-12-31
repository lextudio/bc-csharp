namespace Org.BouncyCastle.Utilities.IO;

using Org.BouncyCastle.Sharpen;

/// <summary>An input stream which copies anything read through it to another stream.</summary>
public partial class TeeInputStream : InputStream {
	private readonly InputStream input;

	private readonly OutputStream output;

	/// <summary>Base constructor.</summary>
	/// <param name="input">input stream to be wrapped.</param>
	/// <param name="output">output stream to copy any input read to.</param>
	public TeeInputStream(System.IO.Stream input, System.IO.Stream output) {
		InputStream input_ = Org.BouncyCastle.Sharpen.InputStream.From(input);
		OutputStream output_ = Org.BouncyCastle.Sharpen.OutputStream.From(output);
		this.input = input_;
		this.output = output_;
	}

	public override int Available() {
		return input.Available();
	}

	public override int ReadInto(byte[] buf) {
		return ReadInto(buf, 0, buf.Length);
	}

	public override int ReadInto(byte[] buf, int off, int len) {
		int i = input.ReadInto(buf, off, len);
		if (i > 0) {
			output.Write(buf, off, i);
		}
		return i;
	}

	public override int Read() {
		int i = input.Read();
		if (i >= 0) {
			output.Write(i);
		}
		return i;
	}

	public override void Close() {
		this.input.Close();
		this.output.Close();
	}

	public virtual OutputStream OutputStream {
		get {
			return output;
		}
	}
}
