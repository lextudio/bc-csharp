namespace Org.BouncyCastle.Utilities.Encoders;

using Org.BouncyCastle.Sharpen;

/// <summary>
/// A buffering class to allow translation from one format to another to
/// be done in discrete chunks.
/// </summary>
public partial class BufferedDecoder {
	protected byte[] buf;

	protected int bufOff;

	protected ITranslator translator;

	/// <param name="translator">the translator to use.</param>
	/// <param name="bufSize">amount of input to buffer for each chunk.</param>
	public BufferedDecoder(ITranslator translator, int bufSize) {
		this.translator = translator;
		if ((bufSize % translator.EncodedBlockSize) != 0) {
			throw new System.ArgumentException("buffer size not multiple of input block size");
		}
		buf = new byte[bufSize];
		bufOff = 0;
	}

	public virtual int ProcessByte(byte @in, byte[] @out, int outOff) {
		int resultLen = 0;
		buf[bufOff++] = @in;
		if (bufOff == buf.Length) {
			resultLen = translator.Decode(buf, 0, buf.Length, @out, outOff);
			bufOff = 0;
		}
		return resultLen;
	}

	public virtual int ProcessBytes(byte[] @in, int inOff, int len, byte[] @out, int outOff) {
		if (len < 0) {
			throw new System.ArgumentException("Can't have a negative input length!");
		}
		int resultLen = 0;
		int gapLen = buf.Length - bufOff;
		if (len > gapLen) {
			JavaSystem.Arraycopy(@in, inOff, buf, bufOff, gapLen);
			resultLen += translator.Decode(buf, 0, buf.Length, @out, outOff);
			bufOff = 0;
			len -= gapLen;
			inOff += gapLen;
			outOff += resultLen;
			int chunkSize = len - (len % buf.Length);
			resultLen += translator.Decode(@in, inOff, chunkSize, @out, outOff);
			len -= chunkSize;
			inOff += chunkSize;
		}
		if (len != 0) {
			JavaSystem.Arraycopy(@in, inOff, buf, bufOff, len);
			bufOff += len;
		}
		return resultLen;
	}
}
