namespace Org.BouncyCastle.Bcpg.OpenPgp.Bc;

using Org.BouncyCastle.Sharpen;
using IDigest = Org.BouncyCastle.Crypto.IDigest;
using IPgpDigestCalculator = Org.BouncyCastle.Bcpg.OpenPgp.IPgpDigestCalculator;
using IPgpDigestCalculatorProvider = Org.BouncyCastle.Bcpg.OpenPgp.IPgpDigestCalculatorProvider;

public partial class BcPgpDigestCalculatorProvider : IPgpDigestCalculatorProvider {
	internal sealed class IPgpDigestCalculator_1 : IPgpDigestCalculator {
		internal IPgpDigestCalculator_1(BcPgpDigestCalculatorProvider outer_, int val_algorithm, BcPgpDigestCalculatorProvider.DigestOutputStream val_stream, IDigest val_dig) {
			this.outer_ = outer_;
			this.val_algorithm = val_algorithm;
			this.val_stream = val_stream;
			this.val_dig = val_dig;
		}

		public int Algorithm {
			get {
				return val_algorithm;
			}
		}

		public OutputStream OutputStream {
			get {
				return val_stream;
			}
		}

		public byte[] Digest {
			get {
				return val_stream.GetDigest();
			}
		}

		public void Reset() {
			val_dig.Reset();
		}

		internal readonly int val_algorithm;

		internal readonly BcPgpDigestCalculatorProvider.DigestOutputStream val_stream;

		internal readonly IDigest val_dig;

		internal readonly BcPgpDigestCalculatorProvider outer_;
	}

	public virtual IPgpDigestCalculator Get(int algorithm) {
		IDigest dig = BcImplProvider.CreateDigest(algorithm);
		BcPgpDigestCalculatorProvider.DigestOutputStream stream = new BcPgpDigestCalculatorProvider.DigestOutputStream(dig);
		return new IPgpDigestCalculator_1(this, algorithm, stream, dig);
	}

	internal partial class DigestOutputStream : OutputStream {
		internal IDigest dig;

		internal DigestOutputStream(IDigest dig) {
			this.dig = dig;
		}

		public override void Write(byte[] bytes, int off, int len) {
			dig.BlockUpdate(bytes, off, len);
		}

		public override void Write(byte[] bytes) {
			dig.BlockUpdate(bytes, 0, bytes.Length);
		}

		public override void Write(int b) {
			dig.Update((byte)b);
		}

		internal virtual byte[] GetDigest() {
			byte[] d = new byte[dig.GetDigestSize()];
			dig.DoFinal(d, 0);
			return d;
		}
	}
}
