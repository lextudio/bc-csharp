using System;

using Org.BouncyCastle.Math;

namespace Org.BouncyCastle.Asn1.X9
{
    partial class X9FieldID
    {

        /// <summary>Return an <see cref="X9FieldID"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="X9FieldID"/>.</returns>
        public static X9FieldID GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new X9FieldID(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));

        /// <summary>Return an <see cref="X9FieldID"/> from the given element, if it is one.</summary>
        /// <param name="element">The element.</param>
        /// <returns>The <see cref="X9FieldID"/>, or null if <paramref name="element"/> is of another type.</returns>
        /// <exception cref="ArgumentNullException"><paramref name="element"/> is null.</exception>
        public static X9FieldID GetOptional(Asn1Encodable element)
        {
            if (element == null)
                throw new ArgumentNullException(nameof(element));

            if (element is X9FieldID x9FieldID)
                return x9FieldID;

            Asn1Sequence asn1Sequence = Asn1Sequence.GetOptional(element);
            if (asn1Sequence != null)
                return new X9FieldID(asn1Sequence);

            return null;
        }

        /// <summary>Return an <see cref="X9FieldID"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="X9FieldID"/>.</returns>
        public static X9FieldID GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new X9FieldID(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));

        /// <summary>Gets the field type.</summary>
        public DerObjectIdentifier FieldType => id;
    }
}
