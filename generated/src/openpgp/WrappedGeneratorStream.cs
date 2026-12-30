namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;

internal partial class WrappedGeneratorStream : OutputStream {
	private readonly OutputStream _out;

	private readonly IStreamGenerator _sGen;

	public WrappedGeneratorStream(OutputStream @out, IStreamGenerator sGen) {
		_out = @out;
		_sGen = sGen;
	}

	public override void Write(byte[] bytes) {
		_out.Write(bytes);
	}

	public override void Write(byte[] bytes, int offset, int length) {
		_out.Write(bytes, offset, length);
	}

	public override void Write(int b) {
		_out.Write(b);
	}

	public override void Flush() {
		_out.Flush();
	}

	public override void Close() {
		_sGen.Close();
	}
}
