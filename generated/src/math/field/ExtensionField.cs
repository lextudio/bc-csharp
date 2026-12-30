namespace Org.BouncyCastle.Math.Field;

using Sharpen;

public partial interface IExtensionField : IFiniteField {
	IFiniteField Subfield { get; }

	int Degree { get; }
}
