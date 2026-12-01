#include <nano/weights/bootstrap_weights.hpp>

nano::bootstrap_weights nano::get_bootstrap_weights (nano::network_type)
{
	// The fork starts from genesis, not from an upstream ledger snapshot.
	return {};
}
