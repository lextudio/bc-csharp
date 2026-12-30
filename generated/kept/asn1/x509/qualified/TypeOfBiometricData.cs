using System;

namespace Org.BouncyCastle.Asn1.X509.Qualified
{
    partial class TypeOfBiometricData
    {

        /// <summary>Return an <see cref="TypeOfBiometricData"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="TypeOfBiometricData"/>.</returns>
        public static TypeOfBiometricData GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            Asn1Utilities.GetInstanceChoice(taggedObject, declaredExplicit, GetInstance);

        /// <summary>Return an <see cref="TypeOfBiometricData"/> from the given element, if it is one.</summary>
        /// <param name="element">The element.</param>
        /// <returns>
        /// The <see cref="TypeOfBiometricData"/>, or null if <paramref name="element"/> is of another type.
        /// </returns>
        /// <exception cref="ArgumentNullException"><paramref name="element"/> is null.</exception>
        public static TypeOfBiometricData GetOptional(Asn1Encodable element)
        {
            if (element == null)
                throw new ArgumentNullException(nameof(element));

            if (element is TypeOfBiometricData typeOfBiometricData)
                return typeOfBiometricData;

            DerInteger predefinedBiometricType = DerInteger.GetOptional(element);
            if (predefinedBiometricType != null)
                return new TypeOfBiometricData(predefinedBiometricType.IntValueExact);

            DerObjectIdentifier biometricDataOid = DerObjectIdentifier.GetOptional(element);
            if (biometricDataOid != null)
                return new TypeOfBiometricData(biometricDataOid);

            return null;
        }

        /// <summary>Return an <see cref="TypeOfBiometricData"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="TypeOfBiometricData"/>.</returns>
        public static TypeOfBiometricData GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            Asn1Utilities.GetTaggedChoice(taggedObject, declaredExplicit, GetInstance);
    }
}
