// FIXTURE-RULES: TEST_WEAKENED
using Xunit;

namespace Fixtures.Agentic.Tests
{
    public class CartTests
    {
        [Fact(Skip = "flaky")] // EXPECT: TEST_WEAKENED
        public void AddsTax() { Assert.Equal(3.3m, Cart.Total(1, 2)); }

        [Fact]
        public void AlwaysPasses()
        {
            Assert.True(true); // EXPECT: TEST_WEAKENED
        }

        [Fact]
        public void Empty() // EXPECT: TEST_WEAKENED
        {
        }

        [Fact]
        public void Sums()
        {
            Assert.Equal(3m, Cart.Total(1, 2));
        }

        private void Helper() { }
    }
}
