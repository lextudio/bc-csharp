using System;

using Org.BouncyCastle.Math;
using Org.BouncyCastle.Math.EC;
using Org.BouncyCastle.Math.Field;

namespace Org.BouncyCastle.Asn1.X9
{
    partial class X9ECParameters
    {

        /// <summary>Return an <see cref="X9ECParameters"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="X9ECParameters"/>.</returns>
        public static X9ECParameters GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit)
        {
            return new X9ECParameters(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));
        }

        /// <summary>Return an <see cref="X9ECParameters"/> from the given element, if it is one.</summary>
        /// <param name="element">The element.</param>
        /// <returns>
        /// The <see cref="X9ECParameters"/>, or null if <paramref name="element"/> is of another type.
        /// </returns>
        /// <exception cref="ArgumentNullException"><paramref name="element"/> is null.</exception>
        public static X9ECParameters GetOptional(Asn1Encodable element)
        {
            if (element == null)
                throw new ArgumentNullException(nameof(element));

            if (element is X9ECParameters x9ECParameters)
                return x9ECParameters;

            Asn1Sequence asn1Sequence = Asn1Sequence.GetOptional(element);
            if (asn1Sequence != null)
            {
                return new X9ECParameters(asn1Sequence);
            }

            return null;
        }

        /// <summary>Return an <see cref="X9ECParameters"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="X9ECParameters"/>.</returns>
        public static X9ECParameters GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit)
        {
            return new X9ECParameters(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
        }
    }
}
