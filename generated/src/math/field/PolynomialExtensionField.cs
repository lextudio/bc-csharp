namespace Org.BouncyCastle.Math.Field;

using Sharpen;

public partial interface IPolynomialExtensionField : IExtensionField {
	IPolynomial MinimalPolynomial { get; }
}
