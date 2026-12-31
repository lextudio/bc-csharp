namespace Org.BouncyCastle.Crypto.Digests;

using Org.BouncyCastle.Sharpen;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;

/// <summary>ASCON v1.2 XOF, <see href="https://ascon.iaik.tugraz.at/">...</see> .</summary>
/// <remarks>
/// <para>
/// <see href="https://csrc.nist.gov/CSRC/media/Projects/lightweight-cryptography/documents/finalist-round/updated-spec-doc/ascon-spec-final.pdf">...</see>
/// </para><para>
/// ASCON v1.2 XOF with reference to C Reference Impl from: <see href="https://github.com/ascon/ascon-c">...</see> .</para><para>Deprecated. Now superseded - please use AsconXof128</para>
/// </remarks>
public partial class AsconXof : AsconXofBase {
	public partial class AsconParameters : Org.BouncyCastle.Sharpen.Enum {
		public static readonly AsconParameters AsconXof = (AsconParameters)new AsconParameters().Init("AsconXof", 0);

		public static readonly AsconParameters AsconXofA = (AsconParameters)new AsconParameters().Init("AsconXofA", 1);

		private static readonly AsconParameters[] values_ = { AsconXof, AsconXofA };

		public static AsconParameters[] Values() {
			return (AsconParameters[])values_.Clone();
		}

		public static AsconParameters ValueOf(string name) {
			return (AsconParameters)Org.BouncyCastle.Sharpen.Enum.ValueOf(typeof(AsconParameters), name);
		}
	}

	internal AsconXof.AsconParameters asconParameters;

	public AsconXof(AsconXof.AsconParameters parameters) {
		BlockSize = 8;
		this.asconParameters = parameters;
		switch (parameters.Ordinal()) {
		case 0 /* AsconXof */:
			ASCON_PB_ROUNDS = 12;
			algorithmName = "Ascon-Xof";
			break;
		case 1 /* AsconXofA */:
			ASCON_PB_ROUNDS = 8;
			algorithmName = "Ascon-XofA";
			break;
		default:
			throw new System.ArgumentException("Invalid parameter settings for Ascon Hash");
		}
		Reset();
	}

	protected override long Pad(int i) {
		return 0x80L << (56 - (i << 3));
	}

	protected override long LoadBytes(byte[] bytes, int inOff) {
		return Pack.BigEndianToLong(bytes, inOff);
	}

	protected override long LoadBytes(byte[] bytes, int inOff, int n) {
		return n <= 0 ? 0L : Pack.BigEndianToLong_High(bytes, inOff, n);
	}

	protected override void SetBytes(long w, byte[] bytes, int inOff) {
		Pack.LongToBigEndian(w, bytes, inOff);
	}

	protected override void SetBytes(long w, byte[] bytes, int inOff, int n) {
		if (n > 0) {
			Pack.LongToBigEndian_High(w, bytes, inOff, n);
		}
	}

	public override void Reset() {
		base.Reset();
		/* initialize */
		switch (asconParameters.Ordinal()) {
		case 0 /* AsconXof */:
			p.Set(-5368810569253202922L, 3121280575360345120L, 7395939140700676632L, 6533890155656471820L, 5710016986865767350L);
			break;
		case 1 /* AsconXofA */:
			p.Set(4940560291654768690L, -3635129828240960206L, -597534922722107095L, 2623493988082852443L, -6283826724160825537L);
			break;
		}
	}
}
