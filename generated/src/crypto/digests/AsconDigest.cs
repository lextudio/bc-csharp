namespace Org.BouncyCastle.Crypto.Digests;

using Org.BouncyCastle.Sharpen;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;

/// <summary>ASCON v1.2 Digest, <see href="https://ascon.iaik.tugraz.at/">...</see> .</summary>
/// <remarks>
/// <para>
/// <see href="https://csrc.nist.gov/CSRC/media/Projects/lightweight-cryptography/documents/finalist-round/updated-spec-doc/ascon-spec-final.pdf">...</see>
/// </para><para>
/// ASCON v1.2 Digest with reference to C Reference Impl from: <see href="https://github.com/ascon/ascon-c">...</see> .</para><para>Deprecated. use Ascon Hash 256 Digest</para>
/// </remarks>
public partial class AsconDigest : AsconBaseDigest {
	public partial class AsconParameters : Org.BouncyCastle.Sharpen.Enum {
		public static readonly AsconParameters AsconHash = (AsconParameters)new AsconParameters().Init("AsconHash", 0);

		public static readonly AsconParameters AsconHashA = (AsconParameters)new AsconParameters().Init("AsconHashA", 1);

		private static readonly AsconParameters[] values_ = { AsconHash, AsconHashA };

		public static AsconParameters[] Values() {
			return (AsconParameters[])values_.Clone();
		}

		public static AsconParameters ValueOf(string name) {
			return (AsconParameters)Org.BouncyCastle.Sharpen.Enum.ValueOf(typeof(AsconParameters), name);
		}
	}

	internal AsconDigest.AsconParameters asconParameters;

	public AsconDigest(AsconDigest.AsconParameters parameters) {
		this.asconParameters = parameters;
		switch (parameters.Ordinal()) {
		case 0 /* AsconHash */:
			ASCON_PB_ROUNDS = 12;
			algorithmName = "Ascon-Hash";
			break;
		case 1 /* AsconHashA */:
			ASCON_PB_ROUNDS = 8;
			algorithmName = "Ascon-HashA";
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
		case 1 /* AsconHashA */:
			p.Set(92044056785660070L, 8326807761760157607L, 3371194088139667532L, -2956994353054992515L, -6828509670848688761L);
			break;
		case 0 /* AsconHash */:
			p.Set(-1255492011513352131L, -8380609354527731710L, -5437372128236807582L, 4834782570098516968L, 3787428097924915520L);
			break;
		}
	}
}
