namespace Org.BouncyCastle.Crypto.Digests;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using IDigest = Org.BouncyCastle.Crypto.IDigest;

public partial class NullDigest : IDigest {
	private NullDigest.OpenByteArrayOutputStream bOut = new NullDigest.OpenByteArrayOutputStream();

	public virtual string AlgorithmName {
		get {
			return "NULL";
		}
	}

	public virtual int GetDigestSize() {
		return bOut.Size();
	}

	public virtual void Update(byte @in) {
		bOut.Write((sbyte)@in);
	}

	public virtual void BlockUpdate(byte[] @in, int inOff, int len) {
		bOut.Write(@in, inOff, len);
	}

	public virtual int DoFinal(byte[] @out, int outOff) {
		int size = bOut.Size();
		bOut.Copy(@out, outOff);
		Reset();
		return size;
	}

	public virtual void Reset() {
		bOut.Reset();
	}

	internal partial class OpenByteArrayOutputStream : ByteArrayOutputStream {
		public override void Reset() {
			base.Reset();
			Arrays.Clear(buf);
		}

		internal virtual void Copy(byte[] @out, int outOff) {
			JavaSystem.Arraycopy(buf, 0, @out, outOff, this.Size());
		}
	}
}
