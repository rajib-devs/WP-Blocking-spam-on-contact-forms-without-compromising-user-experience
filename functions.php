// ============================================
// CF7 Universal Spam Protection
// ============================================

// Layer 1: Honeypot — reject if bot filled the hidden field
add_filter('wpcf7_validate', function($result, $tags) {
    if (!empty($_POST['honeypot-field'])) {
        $result->invalidate(
            new WPCF7_FormTag(['name' => 'first-name', 'type' => 'text']),
            'Submission rejected.'
        );
    }
    return $result;
}, 10, 2);

// Layer 2: Timestamp — reject only if JS never ran (timestamp stayed 0)
add_filter('wpcf7_validate', function($result, $tags) {
    $loaded = isset($_POST['form-timestamp']) ? intval($_POST['form-timestamp']) : 0;
    if ($loaded === 0) {
        $result->invalidate(
            new WPCF7_FormTag(['name' => 'first-name', 'type' => 'text']),
            'Please try again.'
        );
    }
    return $result;
}, 10, 2);

// Layer 3: Block HTML tags and URLs in name fields
add_filter('wpcf7_validate', function($result, $tags) {
    $fields = ['first-name', 'last-name'];
    foreach ($fields as $field) {
        if (!isset($_POST[$field])) continue;
        $value = $_POST[$field];
        if ($value !== strip_tags($value) || preg_match('/(https?:\/\/|www\.)/i', $value)) {
            $result->invalidate(
                new WPCF7_FormTag(['name' => $field, 'type' => 'text']),
                'Invalid content detected.'
            );
            break;
        }
    }
    return $result;
}, 10, 2);

// Layer 2 JS: Overwrite the default:0 timestamp with real time on page load
add_action('wp_footer', function() {
    echo '<script>
    document.addEventListener("DOMContentLoaded", function() {
        document.querySelectorAll("input[name=\'form-timestamp\']").forEach(function(el) {
            el.value = Math.floor(Date.now() / 1000);
        });
    });
    </script>';
});
