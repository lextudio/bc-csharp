using System;

namespace Org.BouncyCastle.Asn1.IsisMtt.X509
{
    partial class DeclarationOfMajority
    {
        /// <summary>A choice type, holding the alternative that was selected.</summary>
        public enum Choice
        {
            /// <summary>The holder is not younger than a given age.</summary>
            NotYoungerThan = 0,
            /// <summary>The holder is of full age in a given country.</summary>
            FullAgeAtCountry = 1,
            /// <summary>The date of birth of the holder.</summary>
            DateOfBirth = 2
        };

        /// <summary>Return an <see cref="DeclarationOfMajority"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">
        /// Must be true: an untagged CHOICE cannot be implicitly tagged.
        /// </param>
        /// <returns>The <see cref="DeclarationOfMajority"/>.</returns>
        /// <exception cref="ArgumentException"><paramref name="declaredExplicit"/> is false.</exception>
        /// <exception cref="ArgumentNullException"><paramref name="taggedObject"/> is null.</exception>
        /// <exception cref="InvalidOperationException">
        /// <paramref name="taggedObject"/> is not context-specific or is not explicitly tagged.
        /// </exception>
        public static DeclarationOfMajority GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            Asn1Utilities.GetInstanceChoice(taggedObject, declaredExplicit, GetInstance);

        /// <summary>Return an <see cref="DeclarationOfMajority"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">
        /// Must be true: an untagged CHOICE cannot be implicitly tagged.
        /// </param>
        /// <returns>The <see cref="DeclarationOfMajority"/>.</returns>
        /// <exception cref="ArgumentException"><paramref name="declaredExplicit"/> is false.</exception>
        /// <exception cref="ArgumentNullException"><paramref name="taggedObject"/> is null.</exception>
        /// <exception cref="InvalidOperationException">
        /// <paramref name="taggedObject"/> is not explicitly tagged.
        /// </exception>
        public static DeclarationOfMajority GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            Asn1Utilities.GetTaggedChoice(taggedObject, declaredExplicit, GetInstance);

        private static Asn1Encodable GetOptionalBaseObject(Asn1TaggedObject taggedObject)
        {
            if (taggedObject.HasContextTag())
            {
                switch (taggedObject.TagNo)
                {
                case (int)Choice.NotYoungerThan:
                    return DerInteger.GetTagged(taggedObject, false);
                case (int)Choice.FullAgeAtCountry:
                    // TODO Add type for fullAgeAtCountry?
                    return Asn1Sequence.GetTagged(taggedObject, false);
                case (int)Choice.DateOfBirth:
                    return Asn1GeneralizedTime.GetTagged(taggedObject, false);
                }
            }

            return null;
        }
    }
}
