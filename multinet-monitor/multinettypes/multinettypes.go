// Copyright (c) 2021 Cisco Systems, Inc. All rights reserved.

// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package multinettypes

import (
	netv1 "github.com/k8snetworkplumbingwg/network-attachment-definition-client/pkg/apis/k8s.cni.cncf.io/v1"
)

type dataplaneOptions struct {
	NetName string `json:"network_name,omitempty"`
}

type NetConf struct {
	DpOptions dataplaneOptions `json:"dataplane_options,omitempty"`
}

type NetConfList struct {
	Name    string     `json:"name,omitempty"`
	Plugins []*NetConf `json:"plugins,omitempty"`
}

var (
	// GroupVersion identifies NetworkAttachmentDefinition resources.
	GroupVersion = netv1.SchemeGroupVersion

	// SchemeBuilder is used to register NetworkAttachmentDefinition resources.
	SchemeBuilder = netv1.SchemeBuilder

	// AddToScheme adds NetworkAttachmentDefinition resources to the scheme.
	AddToScheme = SchemeBuilder.AddToScheme
)
