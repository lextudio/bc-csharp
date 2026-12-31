namespace Org.BouncyCastle.Utilities.IO;

using Org.BouncyCastle.Sharpen;

/// <summary>An output stream which copies anything written into it to another stream.</summary>
public partial class TeeOutputStream : OutputStream {
	private OutputStream output1;

	private OutputStream output2;

	/// <summary>Base constructor.</summary>
	/// <param name="output1">the output stream that is wrapped.</param>
	/// <param name="output2">a secondary stream that anything written to output1 is also written to.</param>
	public TeeOutputStream(System.IO.Stream output1, System.IO.Stream output2) {
		OutputStream output1_ = Org.BouncyCastle.Sharpen.OutputStream.From(output1);
		OutputStream output2_ = Org.BouncyCastle.Sharpen.OutputStream.From(output2);
		this.output1 = output1_;
		this.output2 = output2_;
	}

	public override void Write(byte[] buf) {
		this.output1.Write(buf);
		this.output2.Write(buf);
	}

	public override void Write(byte[] buf, int off, int len) {
		this.output1.Write(buf, off, len);
		this.output2.Write(buf, off, len);
	}

	public override void Write(int b) {
		this.output1.Write(b);
		this.output2.Write(b);
	}

	public override void Flush() {
		this.output1.Flush();
		this.output2.Flush();
	}

	public override void Close() {
		this.output1.Close();
		this.output2.Close();
	}
}
