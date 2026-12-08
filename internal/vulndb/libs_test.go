package vulndb

import "testing"

func TestDetectLibrary(t *testing.T) {
	tests := []struct {
		name    string
		src     string
		wantPkg Package
		wantOK  bool
	}{
		{
			name:    "jquery_cdn_hyphen_min",
			src:     "https://code.jquery.com/jquery-3.4.1.min.js",
			wantPkg: Package{Ecosystem: "npm", Name: "jquery", Version: "3.4.1"},
			wantOK:  true,
		},
		{
			name:    "jquery_local_static",
			src:     "/static/js/jquery-1.12.4.js",
			wantPkg: Package{Ecosystem: "npm", Name: "jquery", Version: "1.12.4"},
			wantOK:  true,
		},
		{
			name:    "cdnjs_jquery",
			src:     "https://cdnjs.cloudflare.com/ajax/libs/jquery/3.5.1/jquery.min.js",
			wantPkg: Package{Ecosystem: "npm", Name: "jquery", Version: "3.5.1"},
			wantOK:  true,
		},
		{
			name:    "jsdelivr_bootstrap_at_version",
			src:     "https://cdn.jsdelivr.net/npm/bootstrap@4.3.1/dist/js/bootstrap.bundle.min.js",
			wantPkg: Package{Ecosystem: "npm", Name: "bootstrap", Version: "4.3.1"},
			wantOK:  true,
		},
		{
			name:    "unpkg_lodash_at_version",
			src:     "https://unpkg.com/lodash@4.17.15/lodash.min.js",
			wantPkg: Package{Ecosystem: "npm", Name: "lodash", Version: "4.17.15"},
			wantOK:  true,
		},
		{
			name:    "googleapis_angularjs_mapped_to_angular",
			src:     "https://ajax.googleapis.com/ajax/libs/angularjs/1.5.7/angular.min.js",
			wantPkg: Package{Ecosystem: "npm", Name: "angular", Version: "1.5.7"},
			wantOK:  true,
		},
		{
			name:    "wordpress_query_ver",
			src:     "/wp-includes/js/jquery/jquery.min.js?ver=3.6.0",
			wantPkg: Package{Ecosystem: "npm", Name: "jquery", Version: "3.6.0"},
			wantOK:  true,
		},
		{
			name:    "local_assets_bootstrap_dir_version",
			src:     "/assets/bootstrap/3.3.7/js/bootstrap.min.js",
			wantPkg: Package{Ecosystem: "npm", Name: "bootstrap", Version: "3.3.7"},
			wantOK:  true,
		},
		{
			name:    "jquery_ui_not_confused_with_jquery",
			src:     "https://code.jquery.com/ui/1.12.1/jquery-ui.min.js",
			wantPkg: Package{Ecosystem: "npm", Name: "jquery-ui", Version: "1.12.1"},
			wantOK:  true,
		},
		{
			name:   "unknown_library",
			src:    "/js/app.min.js",
			wantOK: false,
		},
		{
			name:   "known_library_without_version",
			src:    "/js/jquery.min.js",
			wantOK: false,
		},
		{
			name:    "react_dom_not_confused_with_react",
			src:     "https://unpkg.com/react-dom@16.4.0/umd/react-dom.production.min.js",
			wantPkg: Package{Ecosystem: "npm", Name: "react-dom", Version: "16.4.0"},
			wantOK:  true,
		},
		{
			name:    "jquery_migrate_not_confused_with_jquery",
			src:     "/wp-includes/js/jquery/jquery-migrate.min.js?ver=3.3.2",
			wantPkg: Package{Ecosystem: "npm", Name: "jquery-migrate", Version: "3.3.2"},
			wantOK:  true,
		},
		{
			name:    "cdnjs_angular_dot_js_alias",
			src:     "https://cdnjs.cloudflare.com/ajax/libs/angular.js/1.8.2/angular.min.js",
			wantPkg: Package{Ecosystem: "npm", Name: "angular", Version: "1.8.2"},
			wantOK:  true,
		},
		{
			name:    "angular_direct_alias",
			src:     "/vendor/angular-1.7.9.min.js",
			wantPkg: Package{Ecosystem: "npm", Name: "angular", Version: "1.7.9"},
			wantOK:  true,
		},
		{
			name:    "v_prefix_stripped_and_two_part_version",
			src:     "https://cdn.jsdelivr.net/npm/vue@v2.6/dist/vue.min.js",
			wantPkg: Package{Ecosystem: "npm", Name: "vue", Version: "2.6"},
			wantOK:  true,
		},
		{
			name:    "other_known_libraries_dompurify",
			src:     "https://cdn.jsdelivr.net/npm/dompurify@2.4.0/dist/purify.min.js",
			wantPkg: Package{Ecosystem: "npm", Name: "dompurify", Version: "2.4.0"},
			wantOK:  true,
		},
		{
			name:    "other_known_libraries_moment_handlebars_axios_underscore_knockout_backbone",
			src:     "https://cdnjs.cloudflare.com/ajax/libs/handlebars/4.7.7/handlebars.min.js",
			wantPkg: Package{Ecosystem: "npm", Name: "handlebars", Version: "4.7.7"},
			wantOK:  true,
		},
		{
			name:    "react_core",
			src:     "https://unpkg.com/react@16.4.0/umd/react.production.min.js",
			wantPkg: Package{Ecosystem: "npm", Name: "react", Version: "16.4.0"},
			wantOK:  true,
		},
		{
			name:    "underscore_query_v",
			src:     "/js/underscore-min.js?v=v1.13.6",
			wantPkg: Package{Ecosystem: "npm", Name: "underscore", Version: "1.13.6"},
			wantOK:  true,
		},
		{
			name:    "axios_version",
			src:     "https://cdn.jsdelivr.net/npm/axios@0.21.1/dist/axios.min.js",
			wantPkg: Package{Ecosystem: "npm", Name: "axios", Version: "0.21.1"},
			wantOK:  true,
		},
		{
			name:    "moment_version",
			src:     "/static/moment-2.29.1.min.js",
			wantPkg: Package{Ecosystem: "npm", Name: "moment", Version: "2.29.1"},
			wantOK:  true,
		},
		{
			name:    "knockout_version",
			src:     "/js/knockout-3.5.1.js",
			wantPkg: Package{Ecosystem: "npm", Name: "knockout", Version: "3.5.1"},
			wantOK:  true,
		},
		{
			name:    "backbone_version",
			src:     "/js/backbone-1.4.0.min.js",
			wantPkg: Package{Ecosystem: "npm", Name: "backbone", Version: "1.4.0"},
			wantOK:  true,
		},
		{
			name:   "ip_host_without_library_version_is_not_mistaken_for_version",
			src:    "http://127.0.0.1:8080/js/jquery.min.js",
			wantOK: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := DetectLibrary(tc.src)
			if ok != tc.wantOK {
				t.Fatalf("DetectLibrary(%q) ok = %v, want %v (pkg=%+v)", tc.src, ok, tc.wantOK, got)
			}
			if tc.wantOK && got != tc.wantPkg {
				t.Fatalf("DetectLibrary(%q) = %+v, want %+v", tc.src, got, tc.wantPkg)
			}
		})
	}
}
