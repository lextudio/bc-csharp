namespace Org.BouncyCastle.Pqc.Crypto;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using ISigner = Org.BouncyCastle.Crypto.ISigner;

public sealed partial class MessageSignerAdapter : ISigner {
	private readonly MessageSignerAdapter.Buffer buffer = new MessageSignerAdapter.Buffer();

	private readonly IMessageSigner messageSigner;

	public MessageSignerAdapter(IMessageSigner messageSigner) {
		if (messageSigner == null) {
			throw new System.ArgumentNullException(null, "'messageSigner' cannot be null");
		}
		this.messageSigner = messageSigner;
	}

	public void Init(bool forSigning, ICipherParameters param) {
		messageSigner.Init(forSigning, param);
	}

	public void Update(byte b) {
		buffer.Write((sbyte)b);
	}

	public void BlockUpdate(byte[] @in, int off, int len) {
		buffer.Write(@in, off, len);
	}

	public byte[] GenerateSignature() {
		return messageSigner.GenerateSignature(GetMessage());
	}

	public bool VerifySignature(byte[] signature) {
		return messageSigner.VerifySignature(GetMessage(), signature);
	}

	public void Reset() {
		buffer.Reset();
	}

	private byte[] GetMessage() {
		try {
			return buffer.ToByteArray();
		}
		finally {
			Reset();
		}
	}

	internal sealed partial class Buffer : ByteArrayOutputStream {
		public override void Reset() {
			lock (this) {
				Arrays.Fill(buf, 0, count, unchecked((byte)(0)));
				this.count = 0;
			}
		}
	}
}
