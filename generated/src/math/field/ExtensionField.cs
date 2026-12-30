namespace Org.BouncyCastle.Math.Field;

using Org.BouncyCastle.Sharpen;

public partial interface IExtensionField : IFiniteField {
	IFiniteField Subfield { get; }

	int Degree { get; }
}
