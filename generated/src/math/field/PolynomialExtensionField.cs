namespace Org.BouncyCastle.Math.Field;

using Org.BouncyCastle.Sharpen;

public partial interface IPolynomialExtensionField : IExtensionField {
	IPolynomial MinimalPolynomial { get; }
}
