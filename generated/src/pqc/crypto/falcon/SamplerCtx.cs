namespace Org.BouncyCastle.Pqc.Crypto.Falcon;

using Sharpen;

internal partial class SamplerCtx {
	internal double sigma_min;

	internal FalconRng p;

	internal SamplerCtx() {
		this.sigma_min = 0.0;
		this.p = new FalconRng();
	}
}
