namespace Org.BouncyCastle.Utilities.IO;

using Org.BouncyCastle.Sharpen;

/*
 * An input stream which copies anything read through it to another stream.
 */
public partial class TeeInputStream : InputStream {
	private readonly InputStream input;

	private readonly OutputStream output;

	/*
	 * Base constructor.
	 *
	 * @param input input stream to be wrapped.
	 * @param output output stream to copy any input read to.
	 */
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

	public virtual OutputStream GetOutputStream() {
		return output;
	}
}
