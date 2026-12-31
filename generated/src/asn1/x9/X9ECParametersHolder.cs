namespace Org.BouncyCastle.Asn1.X9;

using Org.BouncyCastle.Sharpen;
using ECCurve = Org.BouncyCastle.Math.EC.ECCurve;

/// <summary>A holding class that allows for X9ECParameters to be lazily constructed.</summary>
public abstract partial class X9ECParametersHolder {
	private ECCurve curve;

	private X9ECParameters @params;

	public virtual ECCurve Curve {
		get {
			lock (this) {
				if (curve == null) {
					curve = CreateCurve();
				}
				return curve;
			}
		}
	}

	public virtual X9ECParameters Parameters {
		get {
			lock (this) {
				if (@params == null) {
					@params = CreateParameters();
				}
				return @params;
			}
		}
	}

	protected virtual ECCurve CreateCurve() {
		return CreateParameters().Curve;
	}

	protected abstract X9ECParameters CreateParameters();
}
