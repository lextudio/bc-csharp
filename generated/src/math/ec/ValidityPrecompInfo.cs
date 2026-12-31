namespace Org.BouncyCastle.Math.EC;

using Org.BouncyCastle.Sharpen;
using IPreCompInfo = Org.BouncyCastle.Math.EC.Multiplier.IPreCompInfo;

internal partial class ValidityPrecompInfo : IPreCompInfo {
	internal const string PRECOMP_NAME = "bc_validity";

	private bool failed = false;

	private bool curveEquationPassed = false;

	private bool orderPassed = false;

	internal virtual bool HasFailed() {
		return failed;
	}

	internal virtual void ReportFailed() {
		failed = true;
	}

	internal virtual bool HasCurveEquationPassed() {
		return curveEquationPassed;
	}

	internal virtual void ReportCurveEquationPassed() {
		curveEquationPassed = true;
	}

	internal virtual bool HasOrderPassed() {
		return orderPassed;
	}

	internal virtual void ReportOrderPassed() {
		orderPassed = true;
	}
}
